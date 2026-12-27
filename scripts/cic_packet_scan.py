"""Offline CIC Friday TCP port_scan evaluation; CSV labels are not packet features."""
import argparse
import csv
import hashlib
import json
import mmap
import struct
import sys
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import detector


def read_labels(path):
    # Minutes and tenths of a second survive in this derived CSV; the hour does not.
    labels = defaultdict(Counter)
    groups = defaultdict(set)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            minute, second = row["Timestamp"].split(":")
            tick = int((int(minute) * 60 + Decimal(second)) * 10)
            src = int(row["Src IP dec"])
            key = (src, int(row["Dst IP dec"]), int(row["Protocol"]),
                   int(row["Src Port"]), int(row["Dst Port"]), tick % 36000)
            label = row["Label"].strip().lower()
            labels[key][label] += 1
            groups[src, tick // 50].add(label)
    return labels, {g for g, kinds in groups.items() if kinds == {"portscan"}}


def evaluate_capture(path, labels, original_groups):
    # Specific to UNB Friday's little-endian Ethernet PCAPNG, microsecond clock.
    observations = defaultdict(set)
    ports = defaultdict(set)
    flags_seen = defaultdict(set)
    packet_count = 0
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        pos = 0
        interface = False
        while pos < len(buf):
            kind, size = struct.unpack_from("<II", buf, pos)
            end = pos + size
            if size < 12 or size % 4 or end > len(buf) or struct.unpack_from("<I", buf, end-4)[0] != size:
                raise ValueError(f"Invalid or incomplete block at {pos}")
            start, pos = pos, end
            if kind == 0x0a0d0d0a:
                if buf[start+8:start+12] != bytes.fromhex("4d3c2b1a"):
                    raise ValueError("Unexpected byte order")
                interface = False
            elif kind == 1:
                if interface or size != 20 or struct.unpack_from("<H", buf, start+8)[0] != 1:
                    raise ValueError("Unexpected interface or timestamp resolution")
                interface = True
            elif kind == 6:
                idx, high, low, cap = struct.unpack_from("<IIII", buf, start+8)
                if not interface or idx or cap > size-32:
                    raise ValueError("Invalid packet/interface")
                packet_count += 1
                frame = start + 28
                ip = frame + 14
                if cap < 34 or buf[ip-2:ip] != b"\x08\x00":
                    continue
                ihl = (buf[ip] & 15) * 4
                proto = buf[ip+9]
                if proto not in (6, 17) or ihl < 20 or cap < 14+ihl+(20 if proto == 6 else 8):
                    continue
                if struct.unpack_from(">H", buf, ip+6)[0] & 0x1fff:
                    continue
                src, dst = struct.unpack_from(">II", buf, ip+12)
                sport, dport = struct.unpack_from(">HH", buf, ip+ihl)
                micros = high << 32 | low
                slot = micros // 5000000
                flags = buf[ip+ihl+13] if proto == 6 else None
                if flags is not None and flags & 18 == 2:
                    ports[src, slot].add(dport)
                tick = ((micros + 50000) // 100000) % 36000
                key = (src, dst, proto, sport, dport, tick)
                if key in labels:
                    observations[key].add(slot)
                    if "portscan" in labels[key]:
                        flags_seen[key].add(flags)
    truth = defaultdict(set)
    mapped = defaultdict(set)
    excluded = Counter()
    observed_flags = Counter()
    for key, counts in labels.items():
        slots = observations.get(key, ())
        if len(slots) != 1 or len(counts) != 1 or sum(counts.values()) != 1:
            excluded["unmatched" if not slots else "ambiguous"] += sum(counts.values())
            continue
        slot, = slots
        label, = counts
        source = key[0]
        truth[source, slot].add(label)
        if label == "portscan":
            mapped[source, key[-1] // 50].add(slot)
            observed_flags[str(sorted(str(f) for f in flags_seen[key]))] += 1
    totals = Counter()
    group_hits = {}
    missed_ports = Counter()      # how far below the threshold the missed scan windows were
    for (source, slot), kinds in truth.items():
        if kinds not in ({"benign"}, {"portscan"}):
            excluded["mixed_or_other_windows"] += 1
            continue
        count = len(ports.get((source, slot), ()))
        result = detector.check(dict(source_ip="192.0.2.1", window_end=slot*5+5,
                                     unique_ports=count, syn_per_second=0, unique_dst_ips=0))
        hit = bool(result and result["attack_type"] == "port_scan")
        totals[("tp" if hit else "fn") if kinds == {"portscan"} else ("fp" if hit else "tn")] += 1
        if kinds == {"portscan"} and not hit:
            missed_ports["0" if not count else "1-4" if count < 5 else "5-9" if count < 10 else "10-19"] += 1
        group_hits[source, slot] = hit
    resolved = Counter()
    for group in original_groups:
        slots = mapped.get(group, set())
        if not slots or any((group[0], s) not in group_hits for s in slots):
            resolved["unresolved"] += 1
        else:
            resolved["any_hit" if any(group_hits[group[0], s] for s in slots) else "no_hit"] += 1
    return dict(packets=packet_count, windows=totals, excluded=excluded,
                missed_scan_windows_by_unique_ports=missed_ports,
                csv_groups=len(original_groups), csv_groups_on_matched_windows=resolved,
                portscan_matched_forward_flag_sets=observed_flags)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("csv", type=Path)
    args = parser.parse_args()
    with args.csv.open("rb") as payload:
        if hashlib.file_digest(payload, "sha256").hexdigest() != "e16fa2655766ed685fe3e43455d7e4024a81f8a1965c1eabf56e53dc9f07fb6b":
            raise SystemExit("Expected the archived Friday CSV")
    print(json.dumps(evaluate_capture(args.pcap, *read_labels(args.csv)), indent=2))
