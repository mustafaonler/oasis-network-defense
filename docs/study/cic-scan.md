# CIC-IDS2017 Friday: scan sensitivity check

[UNB scenario](https://www.unb.ca/cic/datasets/ids-2017.html) · [derived Friday CSV](https://huggingface.co/datasets/bvk/CICIDS-2017/blob/main/friday.csv)
SHA256 e16fa2655766ed685fe3e43455d7e4024a81f8a1965c1eabf56e53dc9f07fb6b

Run `python scripts/cic_scan.py friday.csv` and repeat with `--rst-ack`.
159066 Portscan and 288544 BENIGN flows before grouping. Rows are unordered;
timestamps lack hours, so grouping by source, minute and five-second slot
can merge unrelated hours. Excluded 2136 groups containing other labels
and 9 mixed groups. Only scan rules enabled by supplied features; counts
are groups, not attacks or independent time windows.

TCP: single forward packet, no reply or one backward reset. Default drops
reset exchanges with ACK because direction is ambiguous. Alternative assigns
one ACK to the reset if present. UDP uses distinct destination ports.

Mode | TP | FN | FP | TN | Precision | Recall | F1
---|---:|---:|---:|---:|---:|---:|---:
Conservative |0|49|0|6854|undefined|0%|0%
RST-ACK assumption |40|9|0|6854|100%|81.63%|89.89%

All hits were port_scan. This is a sensitivity analysis, not an improvement
or a live performance estimate. Use timestamped directional packets to resolve
the ambiguity before changing any detection threshold.

## Packet-level result · 2026-12-24

The ambiguity above is resolved with the raw capture. Source:
[Friday-WorkingHours.pcap](https://huggingface.co/datasets/bvsam/cic-ids-2017/blob/main/pcap/Friday-WorkingHours.pcap),
8,839,309,056 bytes, SHA256 beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0
(equal to the hash the host publishes; the capture is a mirror, not the UNB original).
Same derived `friday.csv` as above. Run
`python scripts/cic_packet_scan.py friday.pcap friday.csv` (Python 3.11+, about 30 s).

Each CSV flow is matched to one packet by source, destination, protocol, both ports and
the tenth of a second, so direction and time are exact. Flows that match no packet (3308) or
several hours or slots (1206) are dropped, not guessed. The detector's `port_scan` rule is then
run on real five-second windows built from the SYN packets of every source (SYN without ACK,
distinct destination ports, threshold 20). 9,997,874 packets read.

Level | TP | FN | FP | TN | Precision | Recall | F1
---|---:|---:|---:|---:|---:|---:|---:
Five-second source windows | 59 | 79 | 0 | 19972 | 100% | 42.75% | 59.90%
The 49 CSV groups | 40 hit | 8 no hit, 1 unresolved | | | | 81.63% (40/49) |

The 49 groups give 40 hits: exactly the "RST-ACK assumption" row above, not the conservative
0. The conservative reading was too strict: the matched forward packets are almost all a
bare SYN (157,145 of 158,289 flow keys), so the ACK that made the CSV rows ambiguous
belongs to the reply, not to the scanner's probe.

The 79 missed scan windows hold only 1 to 9 distinct ports (40 with 1–4, 38 with 5–9, 1 with
none); none holds 10 to 19. They are small fragments of a scan, not near-misses of the
threshold, so a lower threshold would not have caught them and none is proposed.

Limits. Only the single-source `port_scan` rule was run, the other rules had zero input. The
windows are aligned to the clock, not to the sensor's own windows, so a scan crossing a
boundary can fall under 20 in both halves. Windows of one capture are correlated, so the
counts are not independent attacks. Excluded: 3308 unmatched and 1206 ambiguous flows and 2619 mixed
windows. This measures the rule on reconstructed features, not live blocking. No threshold,
policy or enforcement was changed.
