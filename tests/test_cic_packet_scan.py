"""scripts/cic_packet_scan.py on a tiny hand-built PCAPNG (no dataset needed).

Run:  python -m unittest tests.test_cic_packet_scan -v
"""
import csv
import struct
import tempfile
import unittest
from pathlib import Path

from scripts import cic_packet_scan as scan

HOUR = 3600 * 7                 # an arbitrary hour boundary: the CSV clock keeps only mm:ss.s
SCANNER, VICTIM, USER = 0x0A000001, 0x0A000063, 0x0A000002
SYN, SYN_ACK, ACK = 0x02, 0x12, 0x10


def block(kind, body):
    size = 12 + len(body)
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def packet(micros, src, dst, sport, dport, flags):
    ip = struct.pack(">BBHHHBBHII", 0x45, 0, 40, 0, 0, 64, 6, 0, src, dst)
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1024, 0, 0)
    frame = b"\0" * 12 + b"\x08\x00" + ip + tcp
    pad = -len(frame) % 4
    body = struct.pack("<IIIII", 0, micros >> 32, micros & 0xFFFFFFFF, len(frame), len(frame))
    return block(6, body + frame + b"\0" * pad)


def write_pcap(path, packets):
    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack("<HHI", 1, 0, 65535))
    path.write_bytes(shb + idb + b"".join(packet(*p) for p in packets))


def write_csv(path, rows):
    cols = ["Timestamp", "Src IP dec", "Dst IP dec", "Protocol", "Src Port", "Dst Port", "Label"]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, cols)
        w.writeheader()
        w.writerows(rows)


def stamp(micros):
    """The CSV's Timestamp: minutes and seconds only, one decimal."""
    seconds = micros / 1e6 % 3600
    return f"{int(seconds // 60):02d}:{seconds % 60:04.1f}"


def flow(micros, src, dst, sport, dport, label):
    return dict(zip(["Timestamp", "Src IP dec", "Dst IP dec", "Protocol", "Src Port",
                     "Dst Port", "Label"], [stamp(micros), src, dst, 6, sport, dport, label]))


def run(packets, rows):
    with tempfile.TemporaryDirectory() as tmp:
        pcap, table = Path(tmp, "a.pcapng"), Path(tmp, "a.csv")
        write_pcap(pcap, packets)
        write_csv(table, rows)
        return scan.evaluate_capture(pcap, *scan.read_labels(table))


class PacketScan(unittest.TestCase):
    def scanner_traffic(self, ports, start):
        """One SYN per port, 0.1 s apart, from SCANNER; the victim answers with a SYN-ACK."""
        packets, rows = [], []
        for i, port in enumerate(ports):
            t = start + i * 100000
            packets.append((t, SCANNER, VICTIM, 40000, port, SYN))
            packets.append((t + 1000, VICTIM, SCANNER, port, 40000, SYN_ACK))
            rows.append(flow(t, SCANNER, VICTIM, 40000, port, "Portscan"))
        return packets, rows

    def test_a_real_scan_is_caught_and_its_csv_group_resolved(self):
        start = (HOUR + 37 * 60) * 10**6 + 5 * 10**6          # slot start, 37 min 05 s
        packets, rows = self.scanner_traffic(range(1, 26), start)   # 25 ports in 2.4 s
        r = run(packets, rows)
        self.assertEqual(r["windows"], {"tp": 1})
        self.assertEqual(r["csv_groups"], 1)
        self.assertEqual(r["csv_groups_on_matched_windows"], {"any_hit": 1})
        # only the SYN counts: the matched forward packets carry the bare SYN flag set
        self.assertEqual(r["portscan_matched_forward_flag_sets"], {"['2']": 25})

    def test_a_scan_under_the_threshold_is_a_miss_not_a_hit(self):
        start = (HOUR + 37 * 60) * 10**6 + 5 * 10**6
        packets, rows = self.scanner_traffic(range(1, 11), start)   # 10 ports
        r = run(packets, rows)
        self.assertEqual(r["windows"], {"fn": 1})
        self.assertEqual(r["csv_groups_on_matched_windows"], {"no_hit": 1})

    def test_a_scan_split_across_two_slots_never_reaches_20_ports(self):
        # 25 ports, but the five-second boundary falls in the middle: 13 + 12 ports
        start = (HOUR + 37 * 60) * 10**6 + int(4.2 * 10**6)
        packets, rows = self.scanner_traffic(range(1, 26), start)
        r = run(packets, rows)
        self.assertEqual(r["windows"], {"fn": 2})

    def test_benign_traffic_is_a_true_negative(self):
        start = (HOUR + 40 * 60) * 10**6
        packets = [(start + i * 10**5, USER, VICTIM, 50000 + i, 80, SYN) for i in range(3)]
        rows = [flow(p[0], USER, VICTIM, p[3], 80, "BENIGN") for p in packets]
        r = run(packets, rows)
        self.assertEqual(r["windows"], {"tn": 1})

    def test_benign_port_sweep_is_a_false_positive(self):
        start = (HOUR + 40 * 60) * 10**6
        packets = [(start + i * 10**5, USER, VICTIM, 50000, 1000 + i, SYN) for i in range(22)]
        rows = [flow(p[0], USER, VICTIM, 50000, p[4], "BENIGN") for p in packets]
        r = run(packets, rows)
        self.assertEqual(r["windows"], {"fp": 1})

    def test_direction_matters(self):
        # the label says SCANNER -> VICTIM, but the packets travel VICTIM -> SCANNER only
        start = (HOUR + 37 * 60) * 10**6 + 5 * 10**6
        packets = [(start + i * 10**5, VICTIM, SCANNER, i + 1, 40000, SYN) for i in range(25)]
        rows = [flow(p[0], SCANNER, VICTIM, 40000, p[3], "Portscan") for p in packets]
        r = run(packets, rows)
        self.assertEqual(r["windows"], {})
        self.assertEqual(r["excluded"]["unmatched"], 25)

    def test_a_flow_seen_in_two_hours_is_ambiguous_and_dropped(self):
        # same mm:ss.s one hour apart: the CSV cannot tell them apart, so neither is scored
        a = (HOUR + 37 * 60) * 10**6 + 5 * 10**6
        b = a + 3600 * 10**6
        packets = [(a, SCANNER, VICTIM, 40000, 22, SYN), (b, SCANNER, VICTIM, 40000, 22, SYN)]
        rows = [flow(a, SCANNER, VICTIM, 40000, 22, "Portscan")]
        r = run(packets, rows)
        self.assertEqual(r["windows"], {})
        self.assertEqual(r["excluded"]["ambiguous"], 1)

    def test_a_truncated_capture_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp, "a.pcapng")
            write_pcap(pcap, [((HOUR) * 10**6, SCANNER, VICTIM, 1, 2, SYN)])
            pcap.write_bytes(pcap.read_bytes()[:-6])
            with self.assertRaises(ValueError):
                scan.evaluate_capture(pcap, {}, set())


if __name__ == "__main__":
    unittest.main()
