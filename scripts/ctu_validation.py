"""Offline CTU-13 flow-start proxy; no packet replay, no network or address exports."""
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import detector
from dashboard import priority_alert
from evaluate import evaluate


def windows(path):
    groups = defaultdict(lambda: (set(), set(), set(), set(), Counter()))
    with path.open(encoding="ascii") as f:
        for r in csv.DictReader(f):
            label = r["Label"]
            if not label.startswith(("flow=From-Botnet", "flow=From-Normal")):
                continue
            if r["Proto"] != "icmp" and (r["Proto"] not in ("tcp", "udp") or not r["Dport"].isdigit()):
                continue
            dt = datetime.fromisoformat(r["StartTime"].replace("/", "-"))
            slot = int((dt - datetime(1970, 1, 1)).total_seconds()) // 5
            labels, hosts, tcp, udp, counts = groups[slot, r["SrcAddr"]]
            labels.add(label.startswith("flow=From-Botnet"))
            hosts.add(r["DstAddr"])
            if r["Proto"] == "icmp":
                counts["icmp"] += 1
            elif r["Proto"] == "udp":
                udp.add(r["Dport"])
                counts["udp"] += 1
            elif "S" in r["State"].split("_")[0]:
                tcp.add(r["Dport"])
                counts["syn"] += 1
    for (slot, src), (labels, hosts, tcp, udp, counts) in sorted(groups.items()):
        if len(labels) == 1:
            yield slot, src, next(iter(labels)), dict(
                source_ip="192.0.2.1", window_end=str(slot), unique_ports=len(tcp),
                unique_dst_ips=len(hosts), syn_per_second=counts["syn"]/5,
                udp_ports=len(udp), udp_per_second=counts["udp"]/5,
                icmp_per_second=counts["icmp"]/5)


def run(path):
    rows, confirmed, last = [], [], {}
    kinds = Counter()
    with patch.object(detector, "HORIZONTAL_SCAN", True):
        for slot, src, label, rec in windows(path):
            alert = detector.check(rec)
            keep = bool(alert)
            if alert:
                kind = alert["attack_type"]
                kinds[kind, label] += 1
                keep = priority_alert(last, src, slot * 5, kind)
            rows.append(dict(attack=label, alert=bool(alert)))
            confirmed.append(dict(attack=label, alert=keep))
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return dict(sha256=digest, n=len(rows), baseline=evaluate(rows)["detection"],
                repeat_review=evaluate(confirmed)["detection"],
                alerts={f"{k}:{v}": n for (k,v), n in kinds.items()})


if __name__ == "__main__":
    print(json.dumps({Path(p).stem: run(Path(p)) for p in sys.argv[1:]}, indent=2))
