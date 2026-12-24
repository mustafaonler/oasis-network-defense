import unittest
from scripts.cic_scan import study


def sample(port, label="Portscan", minute="01"):
    row = {"Timestamp": minute + ":01.1", "Src IP dec": "1", "Dst Port": str(port),
           "Protocol": "6", "Total Fwd Packet": "1", "Total Bwd packets": "1",
           "Bwd RST Flags": "1", "Label": label}
    for flag in "FIN SYN RST PSH ACK URG ECE CWR".split():
        row[flag + " Flag Count"] = int(flag in ("SYN", "RST"))
    return row


class Scan(unittest.TestCase):
    def test_shuffled_and_mixed(self):
        rows = [sample(i) for i in range(20)]
        rows.insert(4, sample(9, "BENIGN", "02"))
        self.assertEqual(study(rows)["detection"]["tp"], 1)
        rows.append(sample(10, "BENIGN"))
        self.assertEqual(study(rows)["excluded"]["mixed"], 1)

    def test_ambiguous_reply(self):
        rows = [sample(i) for i in range(20)]
        rows[0]["ACK Flag Count"] = 1
        self.assertEqual(study(rows)["detection"]["fn"], 1)
        self.assertEqual(study(rows, assume_rst_ack=True)["detection"]["tp"], 1)
