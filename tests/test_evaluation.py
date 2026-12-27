import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import evaluate


class Metrics(unittest.TestCase):
    def test_negative_denominator(self):
        rows = [dict(attack=a, alert=b) for a, b in
                [(True, True), (True, True), (False, True), (False, False)]]
        result = evaluate.evaluate(rows)["detection"]
        self.assertEqual(result["accuracy"], .75)
        self.assertEqual(result["false_positive_rate"], .5)
        self.assertIsNone(evaluate.evaluate(rows[:1])["detection"]["false_positive_rate"])

    def test_counts(self):
        result = evaluate.score([(True, True), (False, True), (True, False), (False, False)])
        self.assertEqual(result, dict(tp=1, fp=1, tn=1, fn=1, precision=.5, recall=.5, f1=.5))
        self.assertIsNone(evaluate.score([(False, False)])["recall"])

    def test_paired(self):
        row = dict(attack=True, alert=True, single_correct=False)
        with self.assertRaises(ValueError):
            evaluate.evaluate([row])
        result = evaluate.evaluate([dict(row, multi_correct=True)])
        self.assertEqual((result["single_correct"], result["multi_correct"]), (0, 1))
