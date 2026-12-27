import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import dashboard
import explainer
import retry


class Validation(unittest.TestCase):
    def test_extended_dry_run_regression(self):
        root = Path(__file__).resolve().parents[1] / "docs" / "extended"
        def read(name):
            return [json.loads(s) for s in (root / name).read_text(encoding="utf8").splitlines()]
        windows = {w["id"]: w for w in read("windows.jsonl")}
        pairs = read("pairs.jsonl")
        self.assertEqual(len(pairs), 12)
        for pair in pairs:
            case = windows[pair["id"]]
            risk = explainer.policy.RISK[case["kind"]]
            duration = explainer.policy.LADDER[explainer.policy.START_STEP[risk]]
            payload = explainer.build_payload((1, "", "", case["kind"], risk, "block",
                                               duration, "dry-run", json.dumps(case["evidence"])))
            for arm in ("single", "multi"):
                with patch.object(explainer, "pick_provider", return_value="gemini"), \
                     patch.object(explainer, "llm_text_gemini", return_value=pair[arm]["text"]):
                    _, text = explainer.explain(payload, False)
                self.assertIn(f"{duration} saniye", text)
                self.assertNotIn("uygulanmıştır", text)
                self.assertIn("gerçek engelleme yapılmadı", text)

    def test_priority_is_scoped_and_expires(self):
        last = {}
        def priority(t, mode="dry-run"):
            return dashboard.priority_alert(last, ("source", mode), t, "horizontal_scan")
        self.assertFalse(priority(0))
        self.assertFalse(priority(10, "enforce"))
        self.assertTrue(priority(60))
        self.assertFalse(priority(121))
        self.assertTrue(dashboard.priority_alert(last, "other", 121, "icmp_flood"))

    def test_sensitive_error_is_not_logged(self):
        exc = ValueError("sensitive URL key=SECRET RESOURCE_EXHAUSTED PerDay")
        with self.assertLogs("retry") as logs:
            retry.log_failure("test", exc)
        self.assertNotIn("SECRET", logs.output[0])
        self.assertIn("PerDay", logs.output[0])

    def test_simulation_does_not_claim_enforcement(self):
        row = (1, "", "", "ack_scan", "medium", "block", 300, "dry-run",
               json.dumps({"ack_ports": 28}))
        payload = explainer.build_payload(row)
        for answer in ("Kaynak 300 saniye engellendi.", "300 saniyelik süre uygulanmıştır.",
                       "Süre risk seviyesinden seçildi."):
            with patch.object(explainer, "pick_provider", return_value="gemini"), \
                 patch.object(explainer, "llm_text_gemini", return_value=answer):
                label, text = explainer.explain(payload, False)
            self.assertIn("fallback", label)
        self.assertIn("gerçek engelleme yapılmadı", text)
        self.assertIn("28", text)
        self.assertNotIn("nmap", text)
        self.assertNotIn("engellendi", text)
