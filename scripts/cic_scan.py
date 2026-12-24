"""CIC Friday scan feature proxy. Clock folds across hours; not live recall."""
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import detector
if __package__:
    from .evaluate import evaluate
else:
    from evaluate import evaluate


def bucket(r):
    minute, sec = r["Timestamp"].split(":")
    return r["Src IP dec"], int(minute), int(float(sec) // 5)


def study(rows, assume_rst_ack=False):
    labels, hits, excluded = Counter(), Counter(), Counter()
    results = []
    groups = defaultdict(list)
    fields = "FIN SYN RST PSH ACK URG ECE CWR".split()
    for row in rows:
        groups[bucket(row)].append((row["Label"].strip().lower(), int(row["Dst Port"]),
            row["Protocol"], row["Total Fwd Packet"], row["Total Bwd packets"],
            int(row["Bwd RST Flags"]), tuple(int(row[f+" Flag Count"]) for f in fields)))
    for group in groups.values():
        kinds = set()
        ports = {k: set() for k in ("unique_ports", "udp_ports", "stealth_ports", "ack_ports")}
        for label, port, proto, forward, backward, resets, counts in group:
            labels[label] += 1
            kinds.add(label)
            if proto == "17":
                ports["udp_ports"].add(port)
            elif proto == "6" and forward == "1" and (backward == "0" or
                    (backward == "1" and resets == 1 and counts[2] == 1
                     and (not counts[4] or assume_rst_ack))):
                flags = sum(1 << i for i, value in enumerate(counts) if value)
                if backward == "1":
                    flags &= ~4
                    if assume_rst_ack and counts[4] == 1:
                        flags &= ~16
                if flags & 2 and not flags & 16:
                    ports["unique_ports"].add(port)
                elif flags in (0, 1, 41):
                    ports["stealth_ports"].add(port)
                elif flags == 16:
                    ports["ack_ports"].add(port)
        if not kinds <= {"benign", "portscan"}:
            excluded["other"] += 1
            continue
        if len(kinds) > 1:
            excluded["mixed"] += 1
            continue
        rec = dict(source_ip="192.0.2.1", window_end="fragment", unique_dst_ips=0,
                   syn_per_second=0, **{k: len(v) for k, v in ports.items()})
        alert = detector.check(rec)
        if alert:
            hits[next(iter(kinds)) + ":" + alert["attack_type"]] += 1
        results.append(dict(attack="portscan" in kinds, alert=bool(alert)))
    return dict(labels=labels, hits=hits, excluded=excluded, **evaluate(results))


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8-sig", newline="") as f:
        print(json.dumps(study(csv.DictReader(f), "--rst-ack" in sys.argv[2:]), indent=2))
