"""Per-attack-type lab baseline in the specialist payload.

Run:  python3 -m unittest discover -s tests -p 'test_specialist_baseline.py' -v
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import specialist  # noqa: E402

ICMP_EVENT = {"packet_count": 1000, "icmp_count": 1000, "icmp_per_second": 200.0}
PORT_EVENT = {"packet_count": 130, "syn_count": 128, "unique_ports": 100, "unique_dst_ips": 1,
              "syn_per_second": 25.6}


class BaselinePerType(unittest.TestCase):
    def test_every_attack_type_has_an_entry(self):
        self.assertEqual(set(specialist.BASELINE_KEYS), set(specialist.AGENTS))

    def test_listed_keys_exist(self):
        for atype, keys in specialist.BASELINE_KEYS.items():
            for k in keys:
                self.assertIn(k, specialist.LAB_BASELINE, f"{atype}: unknown key {k}")

    def test_no_lab_number_is_left_unused(self):
        used = {k for keys in specialist.BASELINE_KEYS.values() for k in keys}
        self.assertEqual(used, set(specialist.LAB_BASELINE))

    def test_focus_text_only_names_keys_that_are_sent(self):
        for atype, text in specialist.FOCUS.items():
            named = set(re.findall(r"normal_traffic_\w+", text))
            self.assertLessEqual(named, set(specialist.BASELINE_KEYS[atype]),
                                 f"{atype}: the focus text names a number the payload lacks")

    def test_payload_carries_only_its_own_numbers(self):
        p = specialist.build_payload("icmp_flood", ICMP_EVENT, "high")
        self.assertEqual(set(p["lab_baseline"]), {"normal_traffic_max_icmp_per_second"})
        self.assertNotIn("normal_traffic_max_syn_per_second", p["lab_baseline"])

    def test_values_are_unchanged(self):
        p = specialist.build_payload("port_scan", PORT_EVENT)
        for k, v in p["lab_baseline"].items():
            self.assertEqual(v, specialist.LAB_BASELINE[k])
        self.assertEqual(p["lab_baseline"]["small_scan_ports_that_raised_no_alert"], 15)

    def test_unknown_type_gets_the_whole_baseline(self):
        p = specialist.build_payload("something_new", PORT_EVENT)
        self.assertEqual(p["lab_baseline"], specialist.LAB_BASELINE)

    def test_the_number_check_rejects_another_types_baseline(self):
        # 3.6 SYN/s is the normal SYN maximum: it belongs to syn_flood, not to an ICMP alert
        p = specialist.build_payload("icmp_flood", ICMP_EVENT, "high")
        self.assertEqual(specialist.unbacked(["Normalde saniyede 3.6 SYN gelir."], p), ["3.6"])
        self.assertEqual(specialist.unbacked(["Normalde saniyede 0.6 ping gelir."], p), [])

    def test_the_focus_numbers_stay_backed(self):
        # port_scan focus: "touches 1 port, a small scan of 15 ports raised no alert"
        p = specialist.build_payload("port_scan", PORT_EVENT)
        self.assertEqual(specialist.unbacked(["Normalde 1 port, 15 port alarm vermedi."], p), [])


if __name__ == "__main__":
    unittest.main()
