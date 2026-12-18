# Offline validation · 2026-12-18

Source: Garcia, Sebastian. Malware Capture Facility Project, [CTU-13 scenario 11](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-52/).
Save capture20110818-2.truncated.pcap.bz2 as traffic.bz2 and detailed-bidirectional-flow-labels/capture20110818-2.binetflow as labels.csv in a private directory.
Run `python scripts/packet_study.py DIRECTORY`. Both SHA256 values matched [the archived run](packets.json).
Separate [flow-only results](../ctu-results.json) are historical, not additional packet observations.

6,336,398 frames; 2,041,511 matched by directed address pair, protocol and overlapping five-second slot (not exact flow).
Only unambiguous normal and bot-origin source windows retained. Across 419 windows: TP 43, FN 30, TN 346, FP 0.
Precision 100%, recall 58.90%, F1 74.14%, FPR 0%. All misses lacked ICMP.
This evaluates detector rules on reconstructed features, not live enforcement.
Bot origin is not an attack label; adjacent windows are correlated.
