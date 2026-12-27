import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from review_study import compare


class ReviewStudy(unittest.TestCase):
    def test_sequence(self):
        def row(slot, source="a"):
            return slot, source, True, dict(source_ip="192.0.2.1", window_end=str(slot),
                unique_ports=1, unique_dst_ips=11, syn_per_second=3)
        metrics = compare([row(i) for i in range(7)])
        self.assertEqual([m["tp"] for m in metrics], [0, 6, 5, 2])
        separate = compare([row(0), row(1, "b"), row(2)])
        self.assertFalse(any(m["tp"] for m in separate))
