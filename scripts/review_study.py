"""Offline only: compare hard alerts and candidate review coverage."""
import sys
from pathlib import Path
from unittest.mock import patch
from ctu_validation import windows, detector
from evaluate import evaluate


def compare(rows):
    base, reviewed, strict = [], [], []
    last = {}
    cadence = {}
    periodic = []
    with patch.object(detector, "HORIZONTAL_SCAN", True):
        for slot, src, truth, rec in rows:
            hit = bool(detector.check(rec))
            signature = tuple(rec.get(k, 0) for k in (
                "unique_dst_ips", "unique_ports", "udp_ports", "syn_per_second",
                "udp_per_second", "icmp_per_second"))
            prev, pattern, interval, run = cadence.get(src, (slot, None, 0, 0))
            gap = slot - prev
            same = signature == pattern and 1 <= gap <= 12
            run = (run + 1 if gap == interval else 2) if same else 1
            cadence[src] = slot, signature, gap, run
            periodic.append(dict(attack=truth, alert=hit or (run >= 6 and any(signature[3:]))))
            flags = {key for key, limit in (
                ("unique_dst_ips", detector.HORIZONTAL_SCAN_MIN_HOSTS),
                ("unique_ports", detector.PORT_SCAN_MIN_PORTS),
                ("udp_ports", detector.UDP_SCAN_MIN_PORTS),
                ("icmp_per_second", detector.ICMP_FLOOD_MIN_RATE),
                ("syn_per_second", detector.SYN_FLOOD_MIN_RATE),
                ("udp_per_second", detector.UDP_FLOOD_MIN_RATE))
                if rec.get(key, 0) >= limit / 2}
            previous, prior, repeated = last.get(src, (slot, set(), set()))
            common = prior & flags if slot == previous + 1 else set()
            review = bool(common)
            strict.append(dict(attack=truth, alert=hit or bool(common & repeated)))
            last[src] = slot, flags, common
            base.append(dict(attack=truth, alert=hit))
            reviewed.append(dict(attack=truth, alert=hit or review))
    return [evaluate(group)["detection"] for group in (base, reviewed, strict, periodic)]


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        print(Path(arg).stem, compare(windows(Path(arg))), flush=True)
