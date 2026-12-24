import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import coordinator as c
import dashboard


class Team(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = str(Path(folder.name) / "test.db")
        with patch.object(c.specialist, "DB_FILE", path), patch.object(c.explainer, "DB_FILE", path):
            c.explainer.open_db().close()
            self.db = c.specialist.open_db()
        self.addCleanup(self.db.close)
        c.setup(self.db)
        self.db.execute("""CREATE TABLE events (id INTEGER PRIMARY KEY,ts,source_ip,attack_type,
                         risk,action,duration_s,mode,evidence,epoch,reason)""")

    def insert(self, kind="port_scan", evidence=None, epoch=5000):
        ev = evidence or {"unique_ports": 24, "source_ip": "10.10.1.65"}
        self.db.execute("INSERT INTO events VALUES(NULL,'now','10.10.1.65',?,?,'block',?,'enforce',?,?,NULL)",
                        (kind, c.policy.RISK[kind], 300 if c.policy.RISK[kind]=="medium" else 1800,
                         json.dumps(ev), epoch))
        self.db.commit()

    def test_history_restart_and_dashboard(self):
        self.insert(epoch=100)
        self.insert(epoch=4990)
        self.insert()
        c.run_once(self.db, True)
        c.run_once(self.db, True)
        events = dashboard.load_events(self.db)
        self.assertEqual(len(events), 3)
        review = events[0]["review"]
        self.assertEqual(review["stage"], "review")
        self.assertEqual(len(review["messages"]), 7)
        self.assertIn("port_scan: 1", review["messages"][1]["text"])
        self.assertEqual(sum(m["calls"] for m in review["messages"]), 0)

    def test_consensus_skips_generation(self):
        self.insert()
        def answer(provider, model, prompt, payload):
            if prompt == c.PROMPT:
                return '{"verdict":"confirm","reason":"Threshold met."}'
            return '{"verdict":"confirm","confidence":"high","risk_opinion":"keep","reasons":["Threshold met."]}'
        with patch.object(c.specialist, "pick_provider", return_value="gemini"), \
             patch.object(c.specialist, "call_llm", side_effect=answer) as api, \
             patch.object(c.explainer, "explain") as generate:
            c.run_once(self.db)
        generate.assert_not_called()
        self.assertEqual(api.call_count, 2)
        messages = dashboard.load_events(self.db)[0]["review"]["messages"]
        self.assertEqual(messages[-1]["model"], "local-consensus")
        self.assertIn("300 saniye", messages[-1]["text"])
        self.assertEqual(sum(m["calls"] for m in messages), 2)

    def test_model_disagreement_and_privacy(self):
        self.insert()
        def answer(provider, model, prompt, payload):
            self.assertNotIn("10.10.", json.dumps(payload))
            if prompt == c.PROMPT:
                return '{"verdict":"disagree","reason":"Bağlam yetersiz."}'
            return '{"verdict":"confirm","confidence":"high","risk_opinion":"keep","reasons":["Eşik aşıldı."]}'
        with patch.object(c.specialist, "pick_provider", return_value="gemini"), \
             patch.object(c.specialist, "call_llm", side_effect=answer), \
             patch.object(c.explainer, "pick_provider", return_value="gemini"), \
             patch.object(c.explainer, "llm_text_gemini", return_value="İnceleme gerekli.") as explain:
            c.run_once(self.db)
        self.assertEqual(explain.call_args.args[0]["review"]["outcome"], "conflict")
        event = dashboard.load_events(self.db)[0]
        self.assertEqual(sum(m["calls"] for m in event["review"]["messages"]), 3)
        self.assertEqual(event["action"], "block")

    def test_invalid_number_and_bad_event(self):
        self.insert(evidence={"unique_ports":"free text"})
        self.insert()
        with patch.object(c.specialist, "pick_provider", return_value="gemini"), \
             patch.object(c.specialist, "call_llm", return_value='{"verdict":"confirm","reason":"999"}'), \
             patch.object(c.explainer, "pick_provider", return_value=None):
            c.run_once(self.db)
        events = dashboard.load_events(self.db)
        self.assertEqual(events[1]["review"]["status"], "error")
        self.assertEqual(events[0]["review"]["stage"], "review")

    def test_notice_gate_and_rate_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            note = dict(action="review", ports=13, windows=3, ip="10.10.1.65", epoch=c.time.time())
            (root / "advice.json").write_text(json.dumps(note))
            with patch.object(c.specialist, "pick_provider", return_value="gemini"), \
                 patch.object(c.specialist, "call_llm", return_value='{"pattern":"recurring","alternative":"unknown"}') as llm:
                c.review_notice(root)
                c.review_notice(root)
                llm.assert_called_once()
                self.assertNotIn(note["ip"], str(llm.call_args))
                self.assertIn("Tekrarlanan", json.loads((root / "assessment.json").read_text())["text"])

    def test_parallel_reviews(self):
        self.insert()
        ready = threading.Barrier(2, timeout=3)
        def concurrent(fn):
            def run(*args):
                ready.wait()
                return fn(*args)
            return run
        with patch.object(c, "analyst", concurrent(c.analyst)), \
             patch.object(c.specialist, "analyze", concurrent(c.specialist.analyze)):
            c.run_once(self.db, True)
        trace = dashboard.load_events(self.db)[0]["review"]["messages"]
        self.assertEqual([m["sender"] for m in trace[2:4]], ["PortScanAgent", "Analyst"])
        self.assertGreaterEqual(trace[-1]["elapsed_ms"], 0)
        self.assertEqual(c.calls("mock(fallback) [retry]"), 2)

    def test_all_profiles(self):
        for kind in c.specialist.AGENTS:
            self.insert(kind, dict.fromkeys(c.specialist.NUM_KEYS + c.specialist.OPTIONAL_KEYS, 50))
        c.run_once(self.db, True)
        events = dashboard.load_events(self.db)
        self.assertEqual(len(events), 13)
        for event in events:
            self.assertEqual(event["review"]["status"], "done", event["attack_type"])
            self.assertEqual(event["analysis"]["agent"], c.specialist.AGENTS[event["attack_type"]])
