#!/usr/bin/env python3
"""Tests for the sensor's live summary (needs scapy: run in the core image).

Run:  python3 -m unittest discover -s tests -p test_sensor.py -v
The OASIS_* variables must be unset, so the VM defaults are checked.
"""
import json
import os
import sys
import tempfile
import unittest
from collections import deque

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
for k in [k for k in os.environ if k.startswith("OASIS_")]:
    del os.environ[k]
import sensor  # noqa: E402
from scapy.all import IP, TCP, UDP, ICMP  # noqa: E402


def packets():
    src = "10.0.1.5"
    out = [IP(src=src, dst="10.0.2.10") / TCP(dport=p, flags="S") for p in range(1, 31)]
    out += [IP(src=src, dst="10.0.2.10") / TCP(dport=80, flags="SA")] * 3     # not a SYN
    out += [IP(src=src, dst="10.0.2.10") / TCP(dport=80, flags="A")] * 4
    out += [IP(src=src, dst="10.0.2.10") / ICMP()] * 2
    out += [IP(src=src, dst="10.0.1.1") / UDP(dport=53)]
    out += [IP(src="10.0.1.6", dst="10.0.2.10") / TCP(dport=22, flags="S")] * 5
    return out


def window_stats():
    with sensor.lock:
        return {ip: {"packet_count": s["packet_count"], "syn_count": s["syn_count"],
                     "dst_ips": sorted(s["dst_ips"]), "syn_ports": sorted(s["syn_ports"])}
                for ip, s in sensor.stats.items()}


class VmUnchanged(unittest.TestCase):
    def setUp(self):
        sensor.stats.clear()
        sensor.live.clear()
        self.saved = sensor.LIVE_FILE

    def tearDown(self):
        sensor.LIVE_FILE = self.saved
        sensor.stats.clear()
        sensor.live.clear()

    def test_vm_defaults(self):
        self.assertIsNone(sensor.LIVE_FILE)
        self.assertIsNone(sensor.LIVE_FWD_IP)
        self.assertEqual(sensor.BPF, "ip and src net 10.0.1.0/24 and not src host 10.0.1.1")
        self.assertEqual(sensor.find_iface(), "enp0s3")

    def test_windows_identical_with_and_without_live(self):
        sensor.LIVE_FILE = None
        for p in packets():
            sensor.handle(p)
        off = window_stats()
        self.assertEqual(len(sensor.live), 0)       # VM: no live counting at all
        sensor.stats.clear()
        sensor.LIVE_FILE = "unused.json"
        for p in packets():
            sensor.handle(p)
        self.assertEqual(window_stats(), off)
        self.assertEqual(off["10.0.1.5"]["packet_count"], 40)
        self.assertEqual(off["10.0.1.5"]["syn_count"], 30)


class LiveCounts(unittest.TestCase):
    def setUp(self):
        sensor.live.clear()
        self.saved = sensor.LIVE_FILE
        sensor.LIVE_FILE = "unused.json"

    def tearDown(self):
        sensor.LIVE_FILE = self.saved
        sensor.live.clear()
        sensor.stats.clear()

    def test_per_second_counts(self):
        for p in packets():
            sensor.handle(p)
        b = sensor.live_bucket(1000)
        self.assertEqual(b["t"], 1000)
        self.assertEqual(b["sources"]["10.0.1.5"], {"pkts": 40, "syn": 30, "ports": 30, "fwd": 0})
        self.assertEqual(b["sources"]["10.0.1.6"], {"pkts": 5, "syn": 5, "ports": 1, "fwd": 0})
        self.assertEqual(list(b["sources"])[0], "10.0.1.5")     # busiest first
        self.assertEqual(sensor.live_bucket(1001)["sources"], {})  # counters were reset

    def test_sources_capped(self):
        for i in range(100):
            sensor.live[f"10.0.1.{i}"]["pkts"] = i + 1
        b = sensor.live_bucket(1)
        self.assertEqual(len(b["sources"]), sensor.LIVE_MAX_SOURCES)
        self.assertEqual(b["dropped_sources"], 100 - sensor.LIVE_MAX_SOURCES)
        self.assertIn("10.0.1.99", b["sources"])
        self.assertNotIn("10.0.1.0", b["sources"])

    def test_file_keeps_last_seconds_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "live.json")
            hist = deque(maxlen=sensor.LIVE_KEEP)
            sizes = []
            for t in range(50):
                for i in range(sensor.LIVE_MAX_SOURCES):
                    sensor.live[f"10.10.1.{i}"]["pkts"] = 60000
                    sensor.live[f"10.10.1.{i}"]["ports"].update(range(100))
                hist.append(sensor.live_bucket(t))
                sensor.write_live(hist, path)
                sizes.append(os.path.getsize(path))
            with open(path) as f:
                data = json.load(f)
            self.assertEqual([s["t"] for s in data["seconds"]], list(range(40, 50)))
            self.assertEqual(os.listdir(d), ["live.json"])          # no temp file left
            self.assertLess(max(sizes), 100 * 1024)                  # bounded, worst case
            self.assertLess(abs(sizes[-1] - sizes[20]), 16)          # stops growing


def tripwire_packets():
    src = "10.0.1.5"
    return [IP(src=src, dst="10.0.2.10") / TCP(dport=23, flags="S"),       # probe
            IP(src=src, dst="10.0.2.10") / TCP(dport=3389, flags="S"),     # probe
            IP(src=src, dst="10.0.2.10") / TCP(dport=23, flags="SA"),      # not a SYN
            IP(src=src, dst="10.0.2.10") / UDP(dport=23),                  # not TCP
            IP(src=src, dst="10.0.2.10") / TCP(dport=80, flags="S")]       # normal port


class Tripwire(unittest.TestCase):
    def setUp(self):
        sensor.stats.clear()
        self.saved = sensor.TRIPWIRE_PORTS

    def tearDown(self):
        sensor.TRIPWIRE_PORTS = self.saved
        sensor.stats.clear()

    def record(self):
        return sensor.window_record("10.0.1.5", sensor.stats["10.0.1.5"], 0, 5)

    def test_vm_has_no_tripwire_field(self):
        self.assertIsNone(sensor.TRIPWIRE_PORTS)
        for p in tripwire_packets():
            sensor.handle(p)
        self.assertNotIn("tripwire_hits", self.record())

    def test_counts_only_syn_to_tripwire_ports(self):
        sensor.TRIPWIRE_PORTS = {21, 23, 445, 3389}
        for p in tripwire_packets():
            sensor.handle(p)
        rec = self.record()
        self.assertEqual(rec["tripwire_hits"], 2)
        self.assertEqual(rec["unique_ports"], 3)        # 23, 3389, 80: other fields unchanged

    def test_other_fields_same_with_and_without_tripwire(self):
        for p in packets():
            sensor.handle(p)
        off = window_stats()
        sensor.stats.clear()
        sensor.TRIPWIRE_PORTS = {21, 23, 445, 3389}
        for p in packets():
            sensor.handle(p)
        self.assertEqual(window_stats(), off)

    def test_vm_collects_no_targets(self):
        self.assertIsNone(sensor.TARGET_FILE)
        for p in packets():
            sensor.handle(p)
        self.assertEqual(len(sensor.targets), 0)

    def test_bad_port_list_rejected(self):
        for bad in ("0", "70000", "23,abc", ""):
            with self.assertRaises((SystemExit, ValueError)):
                sensor.parse_ports(bad)


def stealth_packets():
    src = "10.0.1.5"
    return [IP(src=src, dst="10.0.2.10") / TCP(dport=p, flags="F") for p in range(1, 11)]    \
         + [IP(src=src, dst="10.0.2.10") / TCP(dport=p, flags="") for p in range(11, 21)]    \
         + [IP(src=src, dst="10.0.2.10") / TCP(dport=p, flags="FPU") for p in range(21, 31)] \
         + [IP(src=src, dst="10.0.2.10") / TCP(dport=80, flags="S"),        # normal SYN
            IP(src=src, dst="10.0.2.10") / TCP(dport=80, flags="SA"),       # SYN/ACK
            IP(src=src, dst="10.0.2.10") / TCP(dport=80, flags="FA"),       # normal teardown
            IP(src=src, dst="10.0.2.10") / UDP(dport=80)]                   # not TCP


class Stealth(unittest.TestCase):
    def setUp(self):
        sensor.stats.clear()
        self.saved = sensor.STEALTH_SCAN

    def tearDown(self):
        sensor.STEALTH_SCAN = self.saved
        sensor.stats.clear()

    def record(self):
        return sensor.window_record("10.0.1.5", sensor.stats["10.0.1.5"], 0, 5)

    def test_vm_has_no_stealth_field(self):
        sensor.STEALTH_SCAN = False
        for p in stealth_packets():
            sensor.handle(p)
        rec = self.record()
        self.assertNotIn("stealth_ports", rec)

    def test_counts_null_fin_xmas_ports(self):
        sensor.STEALTH_SCAN = True
        for p in stealth_packets():
            sensor.handle(p)
        rec = self.record()
        self.assertEqual(rec["stealth_ports"], 30)       # 10 FIN + 10 NULL + 10 XMAS
        self.assertEqual(rec["syn_count"], 1)            # only the one normal SYN
        self.assertEqual(rec["unique_ports"], 1)         # SYN/FIN+ACK/etc not counted as scan

    def test_normal_teardown_not_stealth(self):
        sensor.STEALTH_SCAN = True
        # FIN+ACK (0x11) is a normal connection close, never a stealth probe
        for p in [IP(src="10.0.1.5", dst="10.0.2.10") / TCP(dport=p, flags="FA")
                  for p in range(1, 31)]:
            sensor.handle(p)
        self.assertEqual(self.record()["stealth_ports"], 0)


def icmp_packets(n_icmp=60):
    src = "10.0.1.5"
    out = [IP(src=src, dst="10.0.2.10") / ICMP()] * n_icmp          # echo requests
    out += [IP(src=src, dst="10.0.2.10") / TCP(dport=80, flags="S")] * 2   # some TCP too
    out += [IP(src=src, dst="10.0.1.1") / UDP(dport=53)]            # not ICMP
    return out


class IcmpFlood(unittest.TestCase):
    def setUp(self):
        sensor.stats.clear()
        self.saved = sensor.ICMP_FLOOD

    def tearDown(self):
        sensor.ICMP_FLOOD = self.saved
        sensor.stats.clear()

    def record(self):
        return sensor.window_record("10.0.1.5", sensor.stats["10.0.1.5"], 0, 5)

    def test_vm_has_no_icmp_field(self):
        sensor.ICMP_FLOOD = False
        for p in icmp_packets():
            sensor.handle(p)
        rec = self.record()
        self.assertNotIn("icmp_count", rec)
        self.assertNotIn("icmp_per_second", rec)

    def test_counts_icmp_and_rate(self):
        sensor.ICMP_FLOOD = True
        for p in icmp_packets(60):
            sensor.handle(p)
        rec = self.record()
        self.assertEqual(rec["icmp_count"], 60)
        self.assertEqual(rec["icmp_per_second"], 12.0)   # 60 / 5 s window
        self.assertEqual(rec["syn_count"], 2)            # TCP SYNs counted as before

    def test_other_fields_same_with_and_without_icmp(self):
        for p in packets():
            sensor.handle(p)
        off = window_stats()
        sensor.stats.clear()
        sensor.ICMP_FLOOD = True
        for p in packets():
            sensor.handle(p)
        self.assertEqual(window_stats(), off)


def udp_packets():
    src = "10.0.1.5"
    out = [IP(src=src, dst="10.0.2.10") / UDP(dport=p) for p in range(1, 31)]   # 30 ports
    out += [IP(src=src, dst="10.0.2.10") / UDP(dport=53)] * 5                    # port 53 to victim: counted
    out += [IP(src=src, dst="10.0.1.1") / UDP(dport=53)] * 4                     # to gateway DNS: not counted
    out += [IP(src=src, dst="10.0.2.10") / TCP(dport=80, flags="S")]            # not UDP
    return out


class Udp(unittest.TestCase):
    def setUp(self):
        sensor.stats.clear()
        self.saved_udp = sensor.UDP_WATCH
        self.saved_dns = sensor.DNS_SERVER
        sensor.DNS_SERVER = "10.0.1.1"          # lab DNS server, as in the Docker lab

    def tearDown(self):
        sensor.UDP_WATCH = self.saved_udp
        sensor.DNS_SERVER = self.saved_dns
        sensor.stats.clear()

    def record(self):
        return sensor.window_record("10.0.1.5", sensor.stats["10.0.1.5"], 0, 5)

    def test_vm_has_no_udp_fields(self):
        sensor.UDP_WATCH = False
        for p in udp_packets():
            sensor.handle(p)
        rec = self.record()
        self.assertNotIn("udp_count", rec)
        self.assertNotIn("udp_ports", rec)
        self.assertNotIn("udp_per_second", rec)

    def test_counts_udp_ports_and_rate_excluding_dns(self):
        sensor.UDP_WATCH = True
        for p in udp_packets():
            sensor.handle(p)
        rec = self.record()
        self.assertEqual(rec["udp_ports"], 31)          # ports 1-30 plus 53-to-victim; gateway DNS excluded
        self.assertEqual(rec["udp_count"], 35)          # 30 + 5 to victim:53; 4 gateway-DNS excluded
        self.assertEqual(rec["udp_per_second"], 7.0)    # 35 / 5 s window
        self.assertEqual(rec["syn_count"], 1)

    def test_other_fields_same_with_and_without_udp(self):
        for p in packets():
            sensor.handle(p)
        off = window_stats()
        sensor.stats.clear()
        sensor.UDP_WATCH = True
        for p in packets():
            sensor.handle(p)
        self.assertEqual(window_stats(), off)


class SlowScan(unittest.TestCase):
    def setUp(self):
        sensor.stats.clear()
        self.saved = sensor.SLOW_SCAN

    def tearDown(self):
        sensor.SLOW_SCAN = self.saved
        sensor.stats.clear()

    def record(self):
        return sensor.window_record("10.0.1.5", sensor.stats["10.0.1.5"], 0, 5)

    def test_vm_has_no_port_list(self):
        sensor.SLOW_SCAN = False
        for p in [IP(src="10.0.1.5", dst="10.0.2.10") / TCP(dport=p, flags="S")
                  for p in range(1000, 1010)]:
            sensor.handle(p)
        self.assertNotIn("syn_port_list", self.record())

    def test_emits_sorted_syn_ports(self):
        sensor.SLOW_SCAN = True
        for p in [IP(src="10.0.1.5", dst="10.0.2.10") / TCP(dport=p, flags="S")
                  for p in (1005, 1001, 1003)]:
            sensor.handle(p)
        rec = self.record()
        self.assertEqual(rec["syn_port_list"], [1001, 1003, 1005])
        self.assertEqual(rec["unique_ports"], 3)

    def test_list_capped(self):
        sensor.SLOW_SCAN = True
        for p in [IP(src="10.0.1.5", dst="10.0.2.10") / TCP(dport=p, flags="S")
                  for p in range(1, 200)]:            # 199 distinct ports
            sensor.handle(p)
        self.assertEqual(len(self.record()["syn_port_list"]), sensor.SLOW_SCAN_LIST_CAP)


def ack_packets():
    src = "10.0.1.5"
    out = [IP(src=src, dst="10.0.2.10") / TCP(dport=p, flags="A") for p in range(1, 26)]   # 25 ACK-only
    out += [IP(src=src, dst="10.0.2.10") / TCP(dport=80, flags="PA")] * 3      # PSH-ACK (data): not counted
    out += [IP(src=src, dst="10.0.2.10") / TCP(dport=22, flags="S")]           # SYN: not ACK
    return out


class AckScan(unittest.TestCase):
    def setUp(self):
        sensor.stats.clear()
        self.saved = sensor.ACK_SCAN

    def tearDown(self):
        sensor.ACK_SCAN = self.saved
        sensor.stats.clear()

    def record(self):
        return sensor.window_record("10.0.1.5", sensor.stats["10.0.1.5"], 0, 5)

    def test_vm_has_no_ack_field(self):
        sensor.ACK_SCAN = False
        for p in ack_packets():
            sensor.handle(p)
        self.assertNotIn("ack_ports", self.record())

    def test_counts_ack_only_ports(self):
        sensor.ACK_SCAN = True
        for p in ack_packets():
            sensor.handle(p)
        rec = self.record()
        self.assertEqual(rec["ack_ports"], 25)       # 25 ACK-only ports; PSH-ACK and SYN excluded
        self.assertEqual(rec["syn_count"], 1)

    def test_other_fields_same_with_and_without_ack(self):
        for p in packets():
            sensor.handle(p)
        off = window_stats()
        sensor.stats.clear()
        sensor.ACK_SCAN = True
        for p in packets():
            sensor.handle(p)
        self.assertEqual(window_stats(), off)


class Targets(unittest.TestCase):
    def setUp(self):
        sensor.stats.clear()
        sensor.targets.clear()
        self.saved = sensor.TARGET_FILE
        sensor.TARGET_FILE = "unused-in-this-test"

    def tearDown(self):
        sensor.TARGET_FILE = self.saved
        sensor.stats.clear()
        sensor.targets.clear()

    def test_per_target_counts(self):
        v = "10.0.2.10"
        pk = [IP(src="10.0.1.5", dst=v) / TCP(dport=p, flags="S") for p in range(30, 40)]
        pk += [IP(src="10.0.1.6", dst=v) / TCP(dport=p, flags="S") for p in range(40, 50)]
        pk += [IP(src="10.0.1.7", dst=v) / TCP(dport=80, flags="S")] * 3            # a user
        pk += [IP(src="10.0.1.7", dst=v) / TCP(dport=80, flags="A")] * 5            # not SYN
        pk += [IP(src="10.0.1.8", dst=v) / UDP(dport=53)]                           # not TCP
        for p in pk:
            sensor.handle(p)
        rec = sensor.target_record(v, sensor.targets[v], 0, 5)
        self.assertEqual(rec["sources"], 3)
        self.assertEqual(rec["target_unique_ports"], 21)
        self.assertEqual(rec["target_syn_count"], 23)
        self.assertEqual(rec["per_source"]["10.0.1.5"], {"ports": 10, "syn": 10})
        self.assertEqual(rec["per_source"]["10.0.1.7"], {"ports": 1, "syn": 3})
        self.assertNotIn("10.0.1.8", rec["per_source"])

    def test_source_windows_unchanged_with_targets(self):
        for p in packets():
            sensor.handle(p)
        on = window_stats()
        sensor.stats.clear()
        sensor.TARGET_FILE = None
        for p in packets():
            sensor.handle(p)
        self.assertEqual(window_stats(), on)


if __name__ == "__main__":
    unittest.main()
