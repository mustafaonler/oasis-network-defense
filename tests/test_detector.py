#!/usr/bin/env python3
"""Tests for the detector rules (no scapy needed: runs in the core image).

Run:  python3 -m unittest discover -s tests -p test_detector.py -v
The OASIS_* variables must be unset, so the VM whitelist is used.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
for k in [k for k in os.environ if k.startswith("OASIS_")]:
    del os.environ[k]
import detector  # noqa: E402


def window(**kw):
    rec = {"window_start": "t0", "window_end": "t1", "source_ip": "10.0.1.50",
           "packet_count": 3, "syn_count": 1, "unique_ports": 1, "unique_dst_ips": 1,
           "syn_per_second": 0.2}
    rec.update(kw)
    return rec


def kind(rec):
    alert = detector.check(rec)
    return alert["attack_type"] if alert else None


class Rules(unittest.TestCase):
    def test_normal_window_no_alert(self):
        self.assertIsNone(kind(window()))

    def test_vm_window_without_tripwire_field(self):
        self.assertIsNone(kind(window(unique_ports=15)))         # small scan, no field

    def test_tripwire_one_hit(self):
        self.assertEqual(kind(window(tripwire_hits=1)), "tripwire")

    def test_tripwire_zero_hits(self):
        self.assertIsNone(kind(window(tripwire_hits=0)))

    def test_port_scan_wins_over_tripwire(self):
        self.assertEqual(kind(window(unique_ports=30, tripwire_hits=2)), "port_scan")

    def test_syn_flood_wins_over_tripwire(self):
        self.assertEqual(kind(window(syn_per_second=900.0, tripwire_hits=1)), "syn_flood")

    def test_whitelisted_source_never_alerts(self):
        self.assertIsNone(kind(window(source_ip="10.0.1.1", tripwire_hits=5)))

    def test_alert_keeps_evidence_and_reason(self):
        alert = detector.check(window(tripwire_hits=1))
        self.assertEqual(alert["evidence"]["tripwire_hits"], 1)
        self.assertIn("tripwire", alert["reason"])

    def test_stealth_scan_at_threshold(self):
        self.assertEqual(kind(window(stealth_ports=20)), "stealth_scan")

    def test_stealth_scan_below_threshold(self):
        self.assertIsNone(kind(window(stealth_ports=19)))

    def test_vm_window_without_stealth_field(self):
        self.assertIsNone(kind(window()))                        # no stealth_ports field

    def test_port_scan_wins_over_stealth(self):
        # a window with both: SYN ports count as port_scan, which is checked first
        self.assertEqual(kind(window(unique_ports=30, stealth_ports=25)), "port_scan")

    def test_stealth_whitelisted_source_never_alerts(self):
        self.assertIsNone(kind(window(source_ip="10.0.1.1", stealth_ports=50)))

    def test_stealth_alert_keeps_evidence_and_reason(self):
        alert = detector.check(window(stealth_ports=25))
        self.assertEqual(alert["evidence"]["stealth_ports"], 25)
        self.assertIn("NULL/FIN/XMAS", alert["reason"])

    def test_icmp_flood_at_threshold(self):
        self.assertEqual(kind(window(icmp_per_second=50.0)), "icmp_flood")

    def test_icmp_flood_below_threshold(self):
        self.assertIsNone(kind(window(icmp_per_second=49.0)))

    def test_vm_window_without_icmp_field(self):
        self.assertIsNone(kind(window()))                        # no icmp_per_second field

    def test_syn_flood_wins_over_icmp(self):
        # both floods in one window: syn_flood is checked first
        self.assertEqual(kind(window(syn_per_second=900.0, icmp_per_second=900.0)), "syn_flood")

    def test_icmp_whitelisted_source_never_alerts(self):
        self.assertIsNone(kind(window(source_ip="10.0.1.1", icmp_per_second=900.0)))

    def test_icmp_alert_keeps_evidence_and_reason(self):
        alert = detector.check(window(icmp_per_second=120.0))
        self.assertEqual(alert["evidence"]["icmp_per_second"], 120.0)
        self.assertIn("ICMP", alert["reason"])

    def test_udp_scan_at_threshold(self):
        self.assertEqual(kind(window(udp_ports=20)), "udp_scan")

    def test_udp_scan_below_threshold(self):
        self.assertIsNone(kind(window(udp_ports=19)))

    def test_udp_flood_at_threshold(self):
        self.assertEqual(kind(window(udp_per_second=50.0, udp_ports=1)), "udp_flood")

    def test_udp_flood_below_threshold(self):
        self.assertIsNone(kind(window(udp_per_second=49.0, udp_ports=1)))

    def test_udp_scan_wins_over_flood(self):
        # a wide fast scan matches both; the scan is checked first
        self.assertEqual(kind(window(udp_ports=100, udp_per_second=900.0)), "udp_scan")

    def test_vm_window_without_udp_fields(self):
        self.assertIsNone(kind(window()))                        # no udp fields

    def test_udp_whitelisted_source_never_alerts(self):
        self.assertIsNone(kind(window(source_ip="10.0.1.1", udp_ports=100, udp_per_second=900.0)))

    def test_udp_scan_alert_keeps_evidence_and_reason(self):
        alert = detector.check(window(udp_ports=40))
        self.assertEqual(alert["evidence"]["udp_ports"], 40)
        self.assertIn("UDP", alert["reason"])

    def test_udp_flood_alert_keeps_evidence_and_reason(self):
        alert = detector.check(window(udp_per_second=200.0, udp_ports=2))
        self.assertEqual(alert["evidence"]["udp_per_second"], 200.0)
        self.assertIn("UDP", alert["reason"])

    def test_ack_scan_at_threshold(self):
        self.assertEqual(kind(window(ack_ports=20)), "ack_scan")

    def test_ack_scan_below_threshold(self):
        self.assertIsNone(kind(window(ack_ports=19)))

    def test_vm_window_without_ack_field(self):
        self.assertIsNone(kind(window()))                        # no ack_ports field

    def test_ack_whitelisted_source_never_alerts(self):
        self.assertIsNone(kind(window(source_ip="10.0.1.1", ack_ports=100)))

    def test_ack_alert_keeps_evidence_and_reason(self):
        alert = detector.check(window(ack_ports=30))
        self.assertEqual(alert["evidence"]["ack_ports"], 30)
        self.assertIn("ACK-only", alert["reason"])


class Horizontal(unittest.TestCase):
    def setUp(self):
        self.saved = detector.HORIZONTAL_SCAN
        detector.HORIZONTAL_SCAN = True

    def tearDown(self):
        detector.HORIZONTAL_SCAN = self.saved

    def test_at_threshold(self):
        self.assertEqual(kind(window(unique_dst_ips=20)), "horizontal_scan")

    def test_below_threshold(self):
        self.assertIsNone(kind(window(unique_dst_ips=19)))

    def test_off_in_vm(self):
        detector.HORIZONTAL_SCAN = False
        self.assertIsNone(kind(window(unique_dst_ips=50)))

    def test_port_scan_wins(self):
        # a vertical scan on many hosts: port_scan is more specific and checked first
        self.assertEqual(kind(window(unique_ports=30, unique_dst_ips=50)), "port_scan")

    def test_whitelisted_source_never_alerts(self):
        self.assertIsNone(kind(window(source_ip="10.0.1.1", unique_dst_ips=50)))

    def test_alert_keeps_evidence_and_reason(self):
        alert = detector.check(window(unique_dst_ips=40))
        self.assertEqual(alert["evidence"]["unique_dst_ips"], 40)
        self.assertIn("distinct hosts", alert["reason"])


_SLOW_BASE = datetime(2020, 1, 1, 0, 0, 0)


def swin(secs, ports):
    """A window record ending `secs` seconds after a fixed base, carrying a SYN port list."""
    ts = (_SLOW_BASE + timedelta(seconds=secs)).isoformat(timespec="seconds")
    return window(window_start=ts, window_end=ts, unique_ports=len(ports),
                  syn_port_list=sorted(ports))


class SlowScan(unittest.TestCase):
    def setUp(self):
        self.saved = detector.SLOW_SCAN
        detector.SLOW_SCAN = True
        detector._slow_scan.clear()

    def tearDown(self):
        detector.SLOW_SCAN = self.saved
        detector._slow_scan.clear()

    def test_two_small_windows_accumulate(self):
        self.assertIsNone(kind(swin(0, range(1000, 1012))))        # 12 ports, no alert yet
        self.assertEqual(kind(swin(6, range(2000, 2012))), "slow_scan")   # +12 = 24 over 6 s

    def test_same_ports_do_not_accumulate(self):
        self.assertIsNone(kind(swin(0, range(1000, 1015))))        # 15 ports
        self.assertIsNone(kind(swin(6, range(1000, 1015))))        # same 15 ports: union 15

    def test_recent_ports_still_accumulate(self):
        self.assertIsNone(kind(swin(0, range(1000, 1012))))        # 12 ports at t=0
        self.assertEqual(kind(swin(59, range(2000, 2012))), "slow_scan")  # 59 s < 60 s: still 24

    def test_old_ports_expire(self):
        self.assertIsNone(kind(swin(0, range(1000, 1012))))        # 12 ports at t=0
        self.assertIsNone(kind(swin(61, range(2000, 2012))))       # 61 s > 60 s: t=0 pruned, only 12

    def test_single_big_window_is_port_scan_not_slow(self):
        self.assertEqual(kind(swin(0, range(1000, 1030))), "port_scan")   # 30 in one window
        # that window was not folded into the slow-scan history (returned early)
        self.assertIsNone(kind(swin(6, range(2000, 2005))))        # only 5 new ports: union 5

    def test_vm_without_slow_scan_off(self):
        detector.SLOW_SCAN = False
        self.assertIsNone(kind(swin(0, range(1000, 1012))))
        self.assertIsNone(kind(swin(6, range(2000, 2012))))        # no accumulation when off

    def test_whitelisted_source_never_alerts(self):
        r1 = swin(0, range(1000, 1012)); r1["source_ip"] = "10.0.1.1"
        r2 = swin(6, range(2000, 2012)); r2["source_ip"] = "10.0.1.1"
        self.assertIsNone(kind(r1))
        self.assertIsNone(kind(r2))

    def test_alert_keeps_count_and_reason(self):
        kind(swin(0, range(1000, 1012)))
        alert = detector.check(swin(6, range(2000, 2012)))
        self.assertEqual(alert["evidence"]["slow_scan_ports"], 24)
        self.assertEqual(alert["evidence"]["slow_scan_window_seconds"], 60)
        self.assertIn("60s", alert["reason"])


def target(per_source):
    ports = sum(n for n in per_source.values())          # disjoint port ranges in these tests
    return {"window_start": "t0", "window_end": "t1", "dst_ip": "10.0.2.10",
            "sources": len(per_source), "target_unique_ports": ports,
            "target_syn_count": ports,
            "per_source": {ip: {"ports": n, "syn": n} for ip, n in per_source.items()}}


def blamed(rec):
    return sorted(a["source_ip"] for a in detector.check_target(rec))


class Distributed(unittest.TestCase):
    def test_vm_rule_off(self):
        self.assertIsNone(detector.TARGETS_FILE)

    def test_three_sources_ten_ports_each(self):                         # D1
        rec = target({"10.0.1.65": 10, "10.0.1.66": 10, "10.0.1.67": 10})
        self.assertEqual(blamed(rec), ["10.0.1.65", "10.0.1.66", "10.0.1.67"])
        a = detector.check_target(rec)[0]
        self.assertEqual(a["attack_type"], "distributed_scan")
        self.assertEqual(a["evidence"]["target_unique_ports"], 30)
        self.assertEqual(a["evidence"]["distributed_sources"], 3)
        self.assertEqual(a["evidence"]["unique_ports"], 10)

    def test_normal_user_not_blamed(self):                               # D2
        rec = target({"10.0.1.65": 10, "10.0.1.66": 10, "10.0.1.70": 1})
        self.assertEqual(blamed(rec), ["10.0.1.65", "10.0.1.66"])

    def test_below_threshold(self):                                      # D3
        self.assertEqual(blamed(target({"10.0.1.65": 5, "10.0.1.66": 5})), [])

    def test_single_big_scanner_left_to_port_scan(self):                 # D4
        self.assertEqual(blamed(target({"10.0.1.65": 30, "10.0.1.66": 5})), [])

    def test_one_contributor_is_not_distributed(self):
        self.assertEqual(blamed(target({"10.0.1.65": 19, "10.0.1.70": 1})), [])

    def test_whitelisted_source_not_blamed(self):
        rec = target({"10.0.1.65": 10, "10.0.1.66": 10, "10.0.1.1": 10})
        self.assertEqual(blamed(rec), ["10.0.1.65", "10.0.1.66"])


if __name__ == "__main__":
    unittest.main()
