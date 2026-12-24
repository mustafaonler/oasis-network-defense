#!/usr/bin/env python3
"""OASIS specialist agents v0: attack-type specialists giving a second opinion.

Advisory only: never touches the firewall and never changes the risk level.
Router (plain code) -> PortScanAgent / SynFloodAgent (LLM, JSON out) -> number
check -> SQLite. If the LLM fails or invents numbers, a rule-based opinion is
stored instead.
Usage: python src/specialist.py [--mock] [--watch]
"""
import json
import os
import re
import sqlite3
import sys
import time

import policy
from retry import call_with_retry, gemini

DB_FILE = "data/oasis.db"
WINDOW_SECONDS = 5
NUM_KEYS = ("packet_count", "syn_count", "unique_ports", "unique_dst_ips",
            "syn_per_second")
# Present only for some events (tripwire sensor, distributed rule); missing ones are left out.
OPTIONAL_KEYS = ("failed_passwords", "auth_window_seconds",
                 "tripwire_hits", "stealth_ports", "icmp_count", "icmp_per_second",
                 "udp_count", "udp_per_second", "udp_ports",
                 "slow_scan_ports", "slow_scan_window_seconds", "ack_ports",
                 "target_unique_ports", "distributed_sources",
                 "gw_impersonation", "binding_conflicts", "arp_claimed_ips")
THRESHOLDS = {"port_scan": {"min_unique_ports": 20},
              "syn_flood": {"min_syn_per_second": 50},
              "tripwire": {"min_tripwire_hits": 1},
              "stealth_scan": {"min_stealth_ports": 20},
              "icmp_flood": {"min_icmp_per_second": 50},
              "udp_scan": {"min_udp_ports": 20},
              "udp_flood": {"min_udp_per_second": 50},
              "slow_scan": {"min_slow_scan_ports": 20},
              "ack_scan": {"min_ack_ports": 20},
              "ssh_bruteforce": {"min_failures": 5},
              "horizontal_scan": {"min_dst_hosts": 20},
              "distributed_scan": {"min_target_unique_ports": 20, "min_sources": 2,
                                   "min_ports_per_source": 3},
              "arp_spoof": {"min_forged_arp_claims": 1}}
# Numbers measured in our own lab tests (normal web, SSH, small scans).
LAB_BASELINE = {"normal_traffic_max_syn_per_second": 3.6,
                "normal_traffic_unique_ports": 1,
                "small_scan_ports_that_raised_no_alert": 15,
                "normal_traffic_tripwire_hits": 0,
                "normal_traffic_stealth_ports": 0,
                "normal_traffic_max_icmp_per_second": 0.6,
                "normal_traffic_max_udp_per_second": 0.4,
                "normal_traffic_udp_ports": 0,
                "normal_traffic_ack_ports": 1,
                "normal_traffic_unique_dst_ips": 1,
                "normal_traffic_forged_arp_claims": 0}
# Which of those numbers matter for which attack type. The payload carries only these, so the
# model is not offered numbers that have nothing to do with the alert (it once attached a
# real number to the wrong field). Every number a FOCUS text refers to is listed here.
BASELINE_KEYS = {
    "port_scan": ("normal_traffic_unique_ports", "small_scan_ports_that_raised_no_alert",
                  "normal_traffic_unique_dst_ips"),
    "syn_flood": ("normal_traffic_max_syn_per_second", "normal_traffic_unique_ports"),
    "tripwire": ("normal_traffic_tripwire_hits",),
    "distributed_scan": ("normal_traffic_unique_ports",),
    "arp_spoof": ("normal_traffic_forged_arp_claims",),
    "stealth_scan": ("normal_traffic_stealth_ports",),
    "icmp_flood": ("normal_traffic_max_icmp_per_second",),
    "udp_scan": ("normal_traffic_udp_ports",),
    "udp_flood": ("normal_traffic_max_udp_per_second", "normal_traffic_udp_ports"),
    "slow_scan": ("normal_traffic_unique_ports",),
    "ack_scan": ("normal_traffic_ack_ports",),
    "ssh_bruteforce": (),
    "horizontal_scan": ("normal_traffic_unique_dst_ips",),
}
AGENTS = {"port_scan": "PortScanAgent", "syn_flood": "SynFloodAgent",
          "tripwire": "TripwireAgent", "distributed_scan": "DistributedScanAgent",
          "arp_spoof": "ArpSpoofAgent", "stealth_scan": "StealthScanAgent",
          "icmp_flood": "IcmpFloodAgent", "udp_scan": "UdpScanAgent",
          "udp_flood": "UdpFloodAgent", "slow_scan": "SlowScanAgent",
          "ssh_bruteforce": "SshAuthAgent",
          "ack_scan": "AckScanAgent", "horizontal_scan": "HorizontalScanAgent"}

COMMON = (
    "You are a specialist analyst in an autonomous network defense system. "
    "You get one rule-based alert as JSON with numeric fields only, plus lab "
    "baseline numbers. Give an independent second opinion. Answer ONLY with a "
    'JSON object: {"verdict": "confirm|uncertain|disagree", '
    '"confidence": "high|medium|low", "risk_opinion": "keep|raise|lower", '
    '"reasons": ["...", "..."]}. reasons: 2 or 3 short sentences in Turkish. '
    "Quote numbers exactly as given, never invent numbers, never mention IP "
    "addresses, never suggest commands or actions. current_risk is the level "
    "the rules already assigned. Fields ending in _percent are percentages: "
    "write them as percent values, for example 99.0 percent. risk_opinion: use "
    "raise only if current_risk is medium and the evidence is far stronger than "
    "the rule needs; never use raise when current_risk is high; use lower only "
    "if the evidence is weak. repeat_rule shows how often this source was already "
    "blocked in the last hour (prior_blocks_last_hour); you may use it for risk_opinion."
)
FOCUS = {
    "port_scan": (
        "Your specialty is port scans (reconnaissance). Judge: how many distinct "
        "ports were probed in one window, ports per second, the share of SYN "
        "packets, and the number of target hosts (one host = vertical scan, many "
        "hosts = horizontal scan). Compare with the lab baseline: normal traffic "
        "touches 1 port, and a small scan of 15 ports raised no alert."),
    "syn_flood": (
        "Your specialty is SYN floods (denial of service). Judge: SYN per second "
        "versus the rule threshold and versus the maximum seen in normal traffic, "
        "concentration on a single port, the share of SYN among all packets, and "
        "whether a legitimate traffic burst could explain it."),
    "tripwire": (
        "Your specialty is tripwire probes: connection attempts to ports where no lab "
        "service runs (tripwire_hits). Judge: how many tripwire attempts came in one "
        "window, how many distinct ports were probed overall, and whether this looks "
        "like a careful low-volume probe or a mistake. Normal traffic never touches "
        "these ports (lab baseline)."),
    "distributed_scan": (
        "Your specialty is distributed scans: one target probed by several sources that "
        "each stay under the single-source threshold. Judge: target_unique_ports versus "
        "the threshold, how many sources took part (distributed_sources), this source's "
        "share (unique_ports), and whether the split looks coordinated. Compare with the "
        "lab baseline: normal traffic touches 1 port."),
    "arp_spoof": (
        "Your specialty is ARP spoofing (man-in-the-middle). Judge: gw_impersonation "
        "(forged claims of the gateway's address), binding_conflicts (claims of an address "
        "another host was using), arp_claimed_ips, and whether this looks like a deliberate "
        "interception attempt or a misconfiguration. Normal hosts send no forged ARP "
        "(lab baseline)."),
    "stealth_scan": (
        "Your specialty is stealth scans (NULL, FIN and XMAS scans). These send TCP "
        "packets with flag combinations a real connection never uses, to map open ports "
        "while avoiding the SYN that normal scan rules catch. Judge: stealth_ports (how "
        "many distinct ports were probed this way in one window) versus the threshold, and "
        "whether this looks like deliberate evasive reconnaissance. Normal traffic produces "
        "no such packets (lab baseline normal_traffic_stealth_ports is 0)."),
    "icmp_flood": (
        "Your specialty is ICMP floods (ping floods, a denial-of-service attack). Judge: "
        "icmp_per_second versus the rule threshold and versus the maximum seen in normal "
        "traffic (lab baseline normal_traffic_max_icmp_per_second), the total icmp_count in "
        "the window, and whether an ordinary diagnostic ping could explain this volume."),
    "udp_scan": (
        "Your specialty is UDP port scans (reconnaissance, e.g. nmap -sU). Judge: udp_ports "
        "(distinct UDP ports probed in one window) versus the threshold, and whether this "
        "looks like deliberate port mapping. Lab DNS lookups are not counted, so normal "
        "traffic probes almost no UDP ports (lab baseline normal_traffic_udp_ports)."),
    "udp_flood": (
        "Your specialty is UDP floods (a denial-of-service attack). Judge: udp_per_second "
        "versus the rule threshold and versus the maximum seen in normal traffic (lab "
        "baseline normal_traffic_max_udp_per_second), the total udp_count, and whether the "
        "traffic concentrates on few ports (udp_ports). Lab DNS lookups are not counted."),
    "slow_scan": (
        "Your specialty is slow (spread-out) port scans. The attacker keeps each short "
        "window under the one-window port-scan threshold, so slow_scan_ports is the number "
        "of distinct ports the source probed over the last slow_scan_window_seconds. Judge "
        "that count versus the threshold, and how it compares with the single-window "
        "unique_ports; normal traffic touches about one port (lab baseline)."),
    "ack_scan": (
        "Your specialty is ACK scans (nmap -sA, used to map firewall rules). ack_ports is "
        "the number of distinct ports hit with ACK-only packets in one window. A real "
        "connection sends bare ACKs only to a port it already talks to, so ACKs spread over "
        "many ports are a scan. Judge ack_ports versus the threshold."),
    "ssh_bruteforce": "Failed SSH passwords do not prove compromise.",
    "horizontal_scan": (
        "Your specialty is horizontal scans: one source probing the same few ports across "
        "many hosts (unique_dst_ips) to find where a service lives. Judge unique_dst_ips "
        "versus the threshold; normal traffic talks to about one host (lab baseline)."),
}


def load_env(path=".env"):
    if os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def pick_provider():
    if os.environ.get("GEMINI_API_KEY"):
        return "gemini" if gemini.available() else None
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "anthropic"
    return None


def model_for(provider):
    default = "gemini-3.5-flash-lite" if provider == "gemini" else "claude-haiku-5-5"
    return os.environ.get("OASIS_MODEL", default)


def open_db():
    db = sqlite3.connect(DB_FILE, timeout=10)
    db.execute("CREATE TABLE IF NOT EXISTS analyses ("
               "event_id INTEGER PRIMARY KEY, ts TEXT, agent TEXT, model TEXT, "
               "verdict TEXT, confidence TEXT, risk_opinion TEXT, reasons TEXT)")
    db.commit()
    return db


def pending(db):
    return db.execute(
        "SELECT id, ts, attack_type, evidence, risk, source_ip, mode, epoch, duration_s "
        "FROM events WHERE action='block' "
        "AND id NOT IN (SELECT event_id FROM analyses) ORDER BY id").fetchall()


def baseline_for(atype):
    """The lab baseline numbers for one attack type (all of them for an unknown type)."""
    keys = BASELINE_KEYS.get(atype)
    return {k: LAB_BASELINE[k] for k in keys} if keys is not None else dict(LAB_BASELINE)


def build_payload(atype, ev, risk="medium", repeat=None):
    e = {k: ev[k] for k in NUM_KEYS + OPTIONAL_KEYS if ev.get(k) is not None}
    derived = {}   # computed in code, so the LLM never does arithmetic
    if "packet_count" in e:   # unknown for distributed_scan: no share then, not a fake 0
        pk, syn = e["packet_count"] or 0, e.get("syn_count") or 0
        derived["syn_share_percent"] = round(100 * syn / pk, 1) if pk else 0
    if "unique_ports" in e:   # no ports at all for arp_spoof
        derived["unique_ports_per_second"] = round(e["unique_ports"] / WINDOW_SECONDS, 1)
    p = {"attack_type": atype, "current_risk": risk, "evidence": e,
         "derived": derived, "rule_threshold": THRESHOLDS.get(atype, {}),
         "lab_baseline": baseline_for(atype), "window_seconds": e.get("auth_window_seconds", WINDOW_SECONDS)}
    if repeat is not None:
        p["repeat_rule"] = repeat
    return p


def collect(o, out):
    if isinstance(o, bool):
        return
    if isinstance(o, (int, float)):
        out.add(float(o))
    elif isinstance(o, dict):
        for v in o.values():
            collect(v, out)
    elif isinstance(o, list):
        for v in o:
            collect(v, out)


def allowed_numbers(p):
    nums = set()
    collect(p, nums)
    for v in list(nums):
        nums.add(float(round(v)))   # a rounded form may be quoted
    return nums


def unbacked(texts, p):
    """Numbers quoted in texts that the evidence does not back."""
    allowed = allowed_numbers(p)
    bad = []
    for t in texts:
        for tok in re.findall(r"\d+(?:[.,]\d+)?", t):
            val = float(tok.replace(",", "."))
            if not any(abs(val - a) < 1e-6 for a in allowed):
                bad.append(tok)
    return bad


def call_llm(provider, model, system, payload):
    if provider == "gemini":
        from google import genai
        from google.genai import types
        # v1beta: on the v1 API (google-genai 3.x default) some models reject system_instruction.
        client = genai.Client(api_key=os.environ["GEMINI_API_KEY"],
                              http_options=types.HttpOptions(timeout=20000, api_version="v1beta"))
        r = gemini.generate(client,
            model=model, contents=json.dumps(payload),
            config=types.GenerateContentConfig(
                system_instruction=system, max_output_tokens=4000, temperature=0,
                response_mime_type="application/json"))
        reason = str(r.candidates[0].finish_reason) if r.candidates else ""
        if not r.text or "STOP" not in reason:
            raise ValueError("incomplete response: " + reason)
        return r.text
    import anthropic
    client = anthropic.Anthropic(timeout=20)
    m = client.messages.create(
        model=model, max_tokens=600, system=system,
        messages=[{"role": "user", "content": json.dumps(payload)}])
    return m.content[0].text


def parse_opinion(raw):
    raw = re.sub(r"^```(?:json)?|```$", "", raw.strip(), flags=re.M).strip()
    d = json.loads(raw)
    if d.get("verdict") not in ("confirm", "uncertain", "disagree"):
        raise ValueError("bad verdict")
    if d.get("confidence") not in ("high", "medium", "low"):
        raise ValueError("bad confidence")
    if d.get("risk_opinion") not in ("keep", "raise", "lower"):
        raise ValueError("bad risk_opinion")
    reasons = [str(x).replace("`", "").replace("**", "") for x in d.get("reasons", [])][:3]
    if not reasons:
        raise ValueError("no reasons")
    return {"verdict": d["verdict"], "confidence": d["confidence"],
            "risk_opinion": d["risk_opinion"], "reasons": reasons}


def rule_opinion(atype, p):
    e, t = p["evidence"], p["rule_threshold"]
    if atype == "port_scan":
        hit = e["unique_ports"] >= t["min_unique_ports"]
        why = f"{e['unique_ports']} farklı port görüldü, kural eşiği {t['min_unique_ports']}."
    elif atype == "tripwire":
        hits = e.get("tripwire_hits") or 0
        hit = hits >= t["min_tripwire_hits"]
        why = (f"Tuzak portlara {hits} bağlantı denemesi görüldü, "
               f"kural eşiği {t['min_tripwire_hits']}.")
    elif atype == "distributed_scan":
        total = e.get("target_unique_ports") or 0
        hit = total >= t["min_target_unique_ports"]
        why = (f"{e.get('distributed_sources')} kaynak birlikte {total} farklı portu yokladı, "
               f"bu kaynağın payı {e.get('unique_ports')}; kural eşiği {t['min_target_unique_ports']}.")
    elif atype == "stealth_scan":
        ports = e.get("stealth_ports") or 0
        hit = ports >= t["min_stealth_ports"]
        why = (f"{ports} farklı port NULL/FIN/XMAS bayraklarıyla yoklandı, "
               f"kural eşiği {t['min_stealth_ports']}.")
    elif atype == "icmp_flood":
        rate = e.get("icmp_per_second") or 0
        hit = rate >= t["min_icmp_per_second"]
        why = (f"Saniyede {rate} ICMP paketi görüldü, "
               f"kural eşiği {t['min_icmp_per_second']}.")
    elif atype == "udp_scan":
        ports = e.get("udp_ports") or 0
        hit = ports >= t["min_udp_ports"]
        why = (f"{ports} farklı UDP portu yoklandı, "
               f"kural eşiği {t['min_udp_ports']}.")
    elif atype == "udp_flood":
        rate = e.get("udp_per_second") or 0
        hit = rate >= t["min_udp_per_second"]
        why = (f"Saniyede {rate} UDP paketi görüldü, "
               f"kural eşiği {t['min_udp_per_second']}.")
    elif atype == "slow_scan":
        ports = e.get("slow_scan_ports") or 0
        win = e.get("slow_scan_window_seconds") or 0
        hit = ports >= t["min_slow_scan_ports"]
        why = (f"{win} saniyede toplam {ports} farklı port yavaş yavaş yoklandı, "
               f"kural eşiği {t['min_slow_scan_ports']}.")
    elif atype == "ack_scan":
        ports = e.get("ack_ports") or 0
        hit = ports >= t["min_ack_ports"]
        why = (f"{ports} farklı port yalnızca ACK bayraklı paketlerle yoklandı, "
               f"kural eşiği {t['min_ack_ports']}.")
    elif atype == "ssh_bruteforce":
        hit = e["failed_passwords"] >= t["min_failures"]
        why = f"{e['auth_window_seconds']} saniyede {e['failed_passwords']} SSH parola doğrulaması başarısız oldu."
    elif atype == "horizontal_scan":
        hosts = e.get("unique_dst_ips") or 0
        hit = hosts >= t["min_dst_hosts"]
        why = (f"Tek kaynak {hosts} farklı hedef host'u yokladı, "
               f"kural eşiği {t['min_dst_hosts']}.")
    elif atype == "arp_spoof":
        forged = (e.get("gw_impersonation") or 0) + (e.get("binding_conflicts") or 0)
        hit = forged >= t["min_forged_arp_claims"]
        why = (f"{forged} sahte ARP mesajı görüldü (gateway taklidi {e.get('gw_impersonation')}, "
               f"adres çakışması {e.get('binding_conflicts')}); kural eşiği {t['min_forged_arp_claims']}.")
    else:
        hit = e["syn_per_second"] >= t["min_syn_per_second"]
        why = f"Saniyede {e['syn_per_second']} SYN görüldü, kural eşiği {t['min_syn_per_second']}."
    return {"verdict": "confirm" if hit else "uncertain", "confidence": "medium",
            "risk_opinion": "keep", "reasons": [why]}


def analyze(atype, ev, mock, risk="medium", repeat=None):
    """Router: pick the specialist for this attack type, return its opinion."""
    if atype not in AGENTS:
        return None
    agent = AGENTS[atype]
    p = build_payload(atype, ev, risk, repeat)
    provider = None if mock else pick_provider()
    if provider is None:
        return agent, "rules", rule_opinion(atype, p)
    model = model_for(provider)
    retried = False
    try:
        # one retry on HTTP 5xx / timeout; bad JSON or invented numbers are not retried
        raw, retried = call_with_retry(call_llm, provider, model, COMMON + " " + FOCUS[atype], p)
        op = parse_opinion(raw)
        bad = unbacked(op["reasons"], p)
        if bad:
            raise ValueError("numbers not in evidence: " + ",".join(bad))
        if risk == "high" and op["risk_opinion"] == "raise":
            op["risk_opinion"] = "keep"   # already at the top level
        return agent, f"{provider}:{model} (verified)" + (" [retry]" if retried else ""), op
    except Exception as ex:
        again = ",retried" if retried or getattr(ex, "oasis_retried", False) else ""
        return agent, f"rules(fallback:{type(ex).__name__}{again})", rule_opinion(atype, p)


def run_once(db, mock):
    for _id, ts, atype, ev, risk, ip, mode, epoch, dur in pending(db):
        # ip is used for the local repeat count only; it never goes into the payload.
        repeat = policy.repeat_rule(db, ip, mode, epoch, risk, dur)
        res = analyze(atype, json.loads(ev) if ev else {}, mock, risk or "medium", repeat)
        if res is None:
            continue
        agent, label, op = res
        db.execute("INSERT INTO analyses VALUES (?,?,?,?,?,?,?,?)",
                   (_id, time.strftime("%Y-%m-%dT%H:%M:%S"), agent, label,
                    op["verdict"], op["confidence"], op["risk_opinion"],
                    json.dumps(op["reasons"], ensure_ascii=False)))
        db.commit()
        print(f"\n#{_id} {ts} {atype} -> {agent} [{label}]")
        print(f"  Görüş: {op['verdict']} (güven: {op['confidence']}), "
              f"risk önerisi: {op['risk_opinion']}")
        for r in op["reasons"]:
            print("  -", r, flush=True)


def main():
    load_env()
    mock = "--mock" in sys.argv
    db = open_db()
    run_once(db, mock)
    while "--watch" in sys.argv:
        time.sleep(2)
        run_once(db, mock)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Stopped.")
