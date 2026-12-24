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
