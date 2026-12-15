import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import analyst
import ssh_guard
import specialist
import explainer
import json

LINE = "Failed password for invalid user test from 10.10.1.65 port 34567 ssh2"


class DefenseTests(unittest.TestCase):
    def setUp(self):
        analyst.history.clear()
        ssh_guard.failures.clear()

    def test_auth(self):
        for i in range(4):
            self.assertFalse(ssh_guard.check(LINE, i))
        self.assertFalse(ssh_guard.check(LINE.replace(".65 ", ".66 "), 4))
        self.assertFalse(ssh_guard.check(LINE.replace("Failed", "Accepted"), 4))
        self.assertFalse(ssh_guard.check(LINE.replace(".65 ", ".254 "), 4))
        alert, = ssh_guard.check(LINE, 5)
        kind, ev = alert["attack_type"], alert["evidence"]
        self.assertEqual(specialist.analyze(kind, ev, True)[2]["verdict"], "confirm")
        payload = specialist.build_payload(kind, ev)
        self.assertEqual(payload["lab_baseline"], {})
        self.assertNotIn(alert["source_ip"], json.dumps(payload))
        row = (1, "", alert["source_ip"], kind, "high", "block", 1800, "test", json.dumps(ev))
        self.assertIn("SSH", explainer.template_text(explainer.build_payload(row)))

    def test_expiry(self):
        for t in (0, 1, 2, 3, 60):
            self.assertFalse(ssh_guard.check(LINE, t))

    def test_review_only(self):
        def observe(sec):
            return analyst.observe({"source_ip": "10.10.1.65", "unique_ports": 12,
                                    "window_end": f"2026-01-01T00:00:{sec:02}+00:00"})
        self.assertIsNone(observe(0))
        self.assertIsNone(observe(5))
        self.assertIsNone(observe(5))
        self.assertEqual(observe(10)["action"], "review")
        self.assertFalse(analyst.gate(dict(action="block", ports=12, windows=3)))
        self.assertFalse(analyst.gate(dict(action="review", ports=12, windows=3, command="x")))
