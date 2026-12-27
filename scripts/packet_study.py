"""Offline CTU-13/11 truncated Ethernet PCAPNG and flow-labelled window evaluation."""
import bz2
import csv
import hashlib
import json
import socket
import struct
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import detector
from evaluate import evaluate


def packets(path):
    interfaces = []
    with bz2.open(path) as stream:
        while head := stream.read(8):
            kind, size = struct.unpack("<II", head)
            if not 12 <= size <= 1048576:
                raise ValueError("Invalid PCAPNG size")
            body = stream.read(size-8)
            if len(body) != size-8 or struct.unpack_from("<I", body, size-12)[0] != size:
                raise ValueError("Truncated block")
            if kind == 0x0A0D0D0A:
                interfaces.clear()
            elif kind == 1:
                if struct.unpack_from("<H", body)[0] != 1:
                    raise ValueError("Expected Ethernet")
                scale = 1000000
                i = 8
                while i+4 <= size-12:
                    code, length = struct.unpack_from("<HH", body, i)
                    if code == 9:
                        scale = 10 ** body[i+4]
                    i += 4 + ((length+3)//4)*4
                interfaces.append(scale)
            elif kind == 6:
                idx, hi, lo, cap = struct.unpack_from("<IIII", body)
                yield ((hi << 32) + lo) / interfaces[idx], body[20:20+cap]


def labels(path):
    buckets = defaultdict(set)
    local = timezone(timedelta(hours=2))  # Prague, August 2011
    with path.open(encoding="ascii") as f:
        for row in csv.DictReader(f):
            label = row["Label"]
            proto = {"icmp": 1, "tcp": 6, "udp": 17}.get(row["Proto"])
            if not proto or not label.startswith(("flow=From-Normal", "flow=From-Botnet")):
                continue
            ts = datetime.fromisoformat(row["StartTime"].replace("/", "-")).replace(tzinfo=local).timestamp()
            pair = socket.inet_aton(row["SrcAddr"]) + socket.inet_aton(row["DstAddr"])
            for slot in range(int(ts)//5, int(ts+float(row["Dur"]))//5+1):
                buckets[slot, pair, proto].add(label.startswith("flow=From-Botnet"))
    return buckets


def collect(root):
    truth = labels(root/"labels.csv")
    windows = defaultdict(lambda: (set(), set(), set(), set(), Counter()))
    stats = Counter()
    sources = {pair[:4] for _, pair, _ in truth}
    for ts, frame in packets(root/"traffic.bz2"):
        stats["frames"] += 1
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            continue
        stats["ipv4"] += 1
        pair = frame[26:34]
        if pair[:4] not in sources:
            continue
        slot, proto = int(ts)//5, frame[23]
        mark = truth.get((slot, pair, proto))
        if not mark:
            continue
        stats["matched"] += 1
        tags, hosts, tcp, udp, counts = windows[slot, pair[:4]]
        tags.update(mark)
        hosts.add(pair[4:])
        off = 14 + (frame[14] & 15)*4
        if proto == 1:
            counts["icmp"] += 1
        elif proto == 6 and len(frame) >= off+14:
            if frame[off+13] & 18 == 2:
                tcp.add(frame[off+2:off+4])
                counts["syn"] += 1
        elif proto == 17 and len(frame) >= off+4:
            udp.add(frame[off+2:off+4])
            counts["udp"] += 1
        else:
            stats["short_transport"] += 1
    rows = []
    for (slot, src), (tags, hosts, tcp, udp, counts) in sorted(windows.items()):
        if len(tags) != 1:
            stats["ambiguous"] += 1
            continue
        rec = dict(source_ip="192.0.2.1", window_end=str(slot), unique_ports=len(tcp),
                   unique_dst_ips=len(hosts), syn_per_second=counts["syn"]/5,
                   udp_ports=len(udp), udp_per_second=counts["udp"]/5,
                   icmp_per_second=counts["icmp"]/5)
        rows.append((slot, src, next(iter(tags)), rec))
    return stats, rows


def study(root):
    stats, rows = collect(root)
    baseline, enhanced = [], []
    previous = {}
    missed = Counter()
    classes = Counter()
    with patch.object(detector, "HORIZONTAL_SCAN", True):
        for slot, src, attack, rec in rows:
            alert = detector.check(rec)
            hit = bool(alert)
            # Capture 52 only: labelled bot ICMP is a proxy for the documented DoS.
            group = ("bot_icmp" if rec["icmp_per_second"] else "bot_other") if attack else "normal"
            classes[group + ":" + (alert["attack_type"] if hit else "none")] += 1
            review = detector.sustained_review(previous, src, slot*5, rec)
            baseline.append(dict(attack=attack, alert=hit))
            enhanced.append(dict(attack=attack, alert=hit or review))
            if attack and not hit:
                missed["icmp" if rec["icmp_per_second"] else "other"] += 1
    return dict(stats=stats, windows=len(rows), missed=missed, classes=classes,
                baseline=evaluate(baseline)["detection"], with_review=evaluate(enhanced)["detection"],
                hashes={p: hashlib.sha256((root/p).read_bytes()).hexdigest()
                        for p in ("traffic.bz2", "labels.csv")})


if __name__ == "__main__":
    print(json.dumps(study(Path(sys.argv[1])), indent=2))
