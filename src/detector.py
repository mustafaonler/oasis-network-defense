#!/usr/bin/env python3
"""OASIS detector v1: rule-based Port Scan, SYN Flood, ICMP flood, UDP scan/flood, horizontal scan, tripwire, stealth scan, ACK scan, slow scan and distributed scan detection.

Per-source rules are checked in order and the first match wins: a big scan that also
touches a tripwire port is reported as the more telling port_scan. The distributed rule
reads per-target windows (OASIS_TARGET_FILE) and only fires when no single source
already reached the port-scan threshold. The ARP rule reads forged-ARP findings
(OASIS_ARP_FILE) and blames the IP the offending MAC first used.
"""
import json
import analyst
import ssh_guard
import os
import sys
import time
from datetime import datetime

WINDOWS_FILE = "data/windows.jsonl"
ALERTS_FILE = "data/alerts.jsonl"
PORT_SCAN_MIN_PORTS = 20      # distinct SYN ports in one window
SYN_FLOOD_MIN_RATE = 50       # SYN per second from one source
TRIPWIRE_MIN_HITS = 1         # one probe of a port with no service is enough
STEALTH_SCAN_MIN_PORTS = 20   # distinct ports hit with NULL/FIN/XMAS flags in one window
ICMP_FLOOD_MIN_RATE = 50      # ICMP packets per second from one source (ping flood)
UDP_SCAN_MIN_PORTS = 20       # distinct UDP ports probed in one window (nmap -sU)
UDP_FLOOD_MIN_RATE = 50       # UDP packets per second from one source (UDP flood)
# Slow scan: distinct SYN ports a source probes over a sliding window wider than one
# sensor window, to catch a scan kept under PORT_SCAN_MIN_PORTS per window (OASIS_SLOW_SCAN).
SLOW_SCAN = bool(os.environ.get("OASIS_SLOW_SCAN"))   # unset (VM): rule off
SLOW_SCAN_WINDOW_SECONDS = 60
SLOW_SCAN_MIN_PORTS = PORT_SCAN_MIN_PORTS   # same 20 ports, just spread over time
_slow_scan = {}   # source_ip -> list of (window_end_epoch, frozenset(ports)) in the last window
ACK_SCAN_MIN_PORTS = 20       # distinct ports hit with ACK-only packets in one window
# Horizontal scan: one source touching many hosts (few ports each). Reads unique_dst_ips,
# a field every window already has, so it is gated to keep the VM unchanged.
HORIZONTAL_SCAN = bool(os.environ.get("OASIS_HORIZONTAL_SCAN"))   # unset (VM): rule off
HORIZONTAL_SCAN_MIN_HOSTS = 20
# Distributed scan: the same 20 ports of one target, split over several sources.
DIST_MIN_PORTS = PORT_SCAN_MIN_PORTS
DIST_MIN_SOURCE_PORTS = 3     # a source counts as a contributor from 3 ports (a user hits 1)
DIST_MIN_CONTRIBUTORS = 2
TARGETS_FILE = os.environ.get("OASIS_TARGET_FILE") or None   # unset (VM): rule off
SENSOR_WINDOW = 5             # seconds per window (sensor.WINDOW)
ARP_FILE = os.environ.get("OASIS_ARP_FILE") or None          # unset (VM): ARP rule off
ARP_SPOOF_MIN = 1             # one forged claim is enough: normal hosts never send one
# Sources that never raise alerts; OASIS_WHITELIST (comma-separated) overrides.
WHITELIST = {h.strip() for h in os.environ.get("OASIS_WHITELIST", "10.0.1.1").split(",")
             if h.strip()}


def _rec_epoch(rec):
    return datetime.fromisoformat(rec["window_end"]).timestamp()


def slow_scan_union(ip, ports, now):
    """Record this window's ports for ip, drop entries older than the sliding window,
    and return the set of distinct ports seen from ip across it."""
    hist = _slow_scan.setdefault(ip, [])
    if ports:
        hist.append((now, frozenset(ports)))
    cutoff = now - SLOW_SCAN_WINDOW_SECONDS
    hist[:] = [(t, p) for t, p in hist if t >= cutoff]
    if not hist:
        _slow_scan.pop(ip, None)
        return set()
    union = set()
    for _, p in hist:
        union |= p
    return union


def check(rec):
    """Return an alert dict or None."""
    if rec["source_ip"] in WHITELIST:
        return None
    if rec["unique_ports"] >= PORT_SCAN_MIN_PORTS:
        return {
            "time": rec["window_end"],
            "source_ip": rec["source_ip"],
            "attack_type": "port_scan",
            "reason": f"{rec['unique_ports']} distinct ports probed in one window "
                      f"(threshold {PORT_SCAN_MIN_PORTS})",
            "evidence": rec,
        }
    if rec["syn_per_second"] >= SYN_FLOOD_MIN_RATE:
        return {
            "time": rec["window_end"],
            "source_ip": rec["source_ip"],
            "attack_type": "syn_flood",
            "reason": f"{rec['syn_per_second']} SYN/s toward {rec['unique_ports']} port(s) "
                      f"(threshold {SYN_FLOOD_MIN_RATE} SYN/s)",
            "evidence": rec,
        }
    # Only in windows from a sensor with ICMP counting on (absent in the VM: no alert).
    if rec.get("icmp_per_second", 0) >= ICMP_FLOOD_MIN_RATE:
        return {
            "time": rec["window_end"],
            "source_ip": rec["source_ip"],
            "attack_type": "icmp_flood",
            "reason": f"{rec['icmp_per_second']} ICMP/s from one source "
                      f"(threshold {ICMP_FLOOD_MIN_RATE} ICMP/s)",
            "evidence": rec,
        }
    # Horizontal scan: one source probing many hosts (only with the rule on; off in the VM).
    if HORIZONTAL_SCAN and rec["unique_dst_ips"] >= HORIZONTAL_SCAN_MIN_HOSTS:
        return {
            "time": rec["window_end"],
            "source_ip": rec["source_ip"],
            "attack_type": "horizontal_scan",
            "reason": f"{rec['unique_dst_ips']} distinct hosts probed in one window "
                      f"(threshold {HORIZONTAL_SCAN_MIN_HOSTS})",
            "evidence": rec,
        }
    # Only in windows from a sensor with tripwire ports (absent in the VM: no alert).
    if rec.get("tripwire_hits", 0) >= TRIPWIRE_MIN_HITS:
        return {
            "time": rec["window_end"],
            "source_ip": rec["source_ip"],
            "attack_type": "tripwire",
            "reason": f"{rec['tripwire_hits']} connection attempt(s) to tripwire ports "
                      f"(threshold {TRIPWIRE_MIN_HITS})",
            "evidence": rec,
        }
    # Only in windows from a sensor with stealth-scan counting on (absent in the VM: no alert).
    if rec.get("stealth_ports", 0) >= STEALTH_SCAN_MIN_PORTS:
        return {
            "time": rec["window_end"],
            "source_ip": rec["source_ip"],
            "attack_type": "stealth_scan",
            "reason": f"{rec['stealth_ports']} distinct ports probed with NULL/FIN/XMAS flags "
                      f"in one window (threshold {STEALTH_SCAN_MIN_PORTS})",
            "evidence": rec,
        }
    # Only in windows from a sensor with ACK-scan counting on (absent in the VM: no alert).
    if rec.get("ack_ports", 0) >= ACK_SCAN_MIN_PORTS:
        return {
            "time": rec["window_end"],
            "source_ip": rec["source_ip"],
            "attack_type": "ack_scan",
            "reason": f"{rec['ack_ports']} distinct ports probed with ACK-only packets "
                      f"in one window (threshold {ACK_SCAN_MIN_PORTS})",
            "evidence": rec,
        }
    # UDP (only with the UDP watch on; absent in the VM: no alert). A wide probe is a scan;
    # a high rate to few ports is a flood, so the scan is checked first.
    if rec.get("udp_ports", 0) >= UDP_SCAN_MIN_PORTS:
        return {
            "time": rec["window_end"],
            "source_ip": rec["source_ip"],
            "attack_type": "udp_scan",
            "reason": f"{rec['udp_ports']} distinct UDP ports probed in one window "
                      f"(threshold {UDP_SCAN_MIN_PORTS})",
            "evidence": rec,
        }
    if rec.get("udp_per_second", 0) >= UDP_FLOOD_MIN_RATE:
        return {
            "time": rec["window_end"],
            "source_ip": rec["source_ip"],
            "attack_type": "udp_flood",
            "reason": f"{rec['udp_per_second']} UDP/s from one source "
                      f"(threshold {UDP_FLOOD_MIN_RATE} UDP/s)",
            "evidence": rec,
        }
    # Slow scan: reached only when no single-window rule fired, so every window folded in
    # here already stayed under PORT_SCAN_MIN_PORTS. Union their ports over the wider window.
    if SLOW_SCAN and "syn_port_list" in rec:
        ports = slow_scan_union(rec["source_ip"], rec["syn_port_list"], _rec_epoch(rec))
        if len(ports) >= SLOW_SCAN_MIN_PORTS:
            ev = dict(rec)
            ev["slow_scan_ports"] = len(ports)
            ev["slow_scan_window_seconds"] = SLOW_SCAN_WINDOW_SECONDS
            return {
                "time": rec["window_end"],
                "source_ip": rec["source_ip"],
                "attack_type": "slow_scan",
                "reason": f"{len(ports)} distinct ports probed over {SLOW_SCAN_WINDOW_SECONDS}s "
                          f"(threshold {SLOW_SCAN_MIN_PORTS}), no single window reached "
                          f"{PORT_SCAN_MIN_PORTS}",
                "evidence": ev,
            }
    return None


def check_target(rec):
    """Return one distributed_scan alert per contributing source (or an empty list)."""
    per = rec["per_source"]
    if rec["target_unique_ports"] < DIST_MIN_PORTS:
        return []
    if any(s["ports"] >= PORT_SCAN_MIN_PORTS for s in per.values()):
        return []                 # that source is already a port_scan on its own
    contrib = {ip: s for ip, s in per.items()
               if s["ports"] >= DIST_MIN_SOURCE_PORTS and ip not in WHITELIST}
    if len(contrib) < DIST_MIN_CONTRIBUTORS:
        return []
    alerts = []
    for ip, s in sorted(contrib.items()):
        alerts.append({
            "time": rec["window_end"],
            "source_ip": ip,
            "attack_type": "distributed_scan",
            "reason": f"{len(contrib)} sources probed {rec['target_unique_ports']} distinct ports "
                      f"of one target in one window (threshold {DIST_MIN_PORTS}); "
                      f"this source {s['ports']}",
            "evidence": {
                "window_start": rec["window_start"], "window_end": rec["window_end"],
                "dst_ip": rec["dst_ip"],                 # kept for the analyst, never sent to the LLM
                "syn_count": s["syn"], "unique_ports": s["ports"], "unique_dst_ips": 1,
                "syn_per_second": round(s["syn"] / SENSOR_WINDOW, 1),
                "target_unique_ports": rec["target_unique_ports"],
                "distributed_sources": len(contrib),
            },
        })
    return alerts


def check_arp(rec):
    """Return an arp_spoof alert for the IP behind the offending MAC (or an empty list)."""
    forged = rec["gw_impersonation"] + rec["binding_conflicts"]
    if forged < ARP_SPOOF_MIN:
        return []
    ip = rec.get("source_ip")
    if not ip:
        print(f"ARP spoof from {rec['mac']}: no IP seen from it yet, cannot block", flush=True)
        return []
    if ip in WHITELIST:
        return []
    kinds = []
    if rec["gw_impersonation"]:
        kinds.append(f"{rec['gw_impersonation']} claim(s) of the gateway's IP")
    if rec["binding_conflicts"]:
        kinds.append(f"{rec['binding_conflicts']} claim(s) of an IP in use by another host")
    return [{
        "time": rec["window_end"],
        "source_ip": ip,
        "attack_type": "arp_spoof",
        "reason": "forged ARP: " + ", ".join(kinds) + f" (threshold {ARP_SPOOF_MIN})",
        "evidence": {
            "window_start": rec["window_start"], "window_end": rec["window_end"],
            "mac": rec["mac"], "claimed_ip_list": rec["claimed_ip_list"],   # for the responder
            "gw_impersonation": rec["gw_impersonation"],
            "binding_conflicts": rec["binding_conflicts"],
            "arp_claimed_ips": rec["arp_claimed_ips"],
        },
    }]


def emit(alert, out):
    line = json.dumps(alert)
    print("ALERT", line, flush=True)
    out.write(line + "\n")
    out.flush()


def sustained_review(previous, source, epoch, rec):
    """Advisory only: repeated elevated ICMP activity in adjacent windows."""
    prior = previous.get(source)
    if rec.get("icmp_per_second", 0) < ICMP_FLOOD_MIN_RATE / 2:
        previous.pop(source, None)
        return False
    previous[source] = epoch
    return prior is not None and 0 < epoch - prior <= SENSOR_WINDOW


def check_window(rec):
    alert = check(rec)
    path = os.getenv("OASIS_ADVICE")
    if alert:
        analyst.history.pop(rec["source_ip"], None)
    if path and not alert and rec["source_ip"] not in WHITELIST:
        try:
            note = analyst.observe(rec)
            if note:
                analyst.publish(note, path)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print("Advice unavailable:", exc, flush=True)
    return [alert] if alert else []


def main():
    replay = "--replay" in sys.argv
    inputs = [(WINDOWS_FILE, check_window)]
    if TARGETS_FILE:
        inputs.append((TARGETS_FILE, check_target))
    if ARP_FILE:
        inputs.append((ARP_FILE, check_arp))
    with open(ALERTS_FILE, "a") as out:
        files = []
        for path, rule in inputs:
            f = open(path)
            if not replay:
                f.seek(0, 2)  # start from the end: only new windows
            files.append((f, rule))
        if not replay:
            print("Detector watching for new windows. Ctrl+C to stop.", flush=True)
            if TARGETS_FILE:
                print(f"Also watching per-target windows: {TARGETS_FILE}", flush=True)
            if ARP_FILE:
                print(f"Also watching ARP findings: {ARP_FILE}", flush=True)
        auth = None
        path = os.getenv("OASIS_AUTH_LOG") if not replay else None
        while True:
            idle = True
            if path and auth is None:
                try:
                    auth = open(path, errors="replace")
                    auth.seek(0, 2)
                except FileNotFoundError:
                    pass
            if auth:
                line = auth.readline()
                if line:
                    idle = False
                    for alert in ssh_guard.check(line):
                        emit(alert, out)
            for f, rule in files:
                line = f.readline()
                if line:
                    idle = False
                    for alert in rule(json.loads(line)):
                        emit(alert, out)
            if idle:
                if replay:
                    break
                time.sleep(0.5)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Stopped.")
