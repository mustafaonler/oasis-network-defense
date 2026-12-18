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

## Family vs normal (%)

Run `python scripts/by_type.py`. Each synthetic row uses six labelled examples
and the same 37 normal controls from the archived pilot. CTU uses 43 bot-origin
ICMP windows as a scenario proxy against 346 normal windows, excluding 30 other
bot windows. This is not independent attack-level ground truth.

Family | Precision | Recall | F1 | FPR
---|---:|---:|---:|---:
ICMP flood (CTU proxy) |100|100|100|0
Port scan (synthetic)|80|66.67|72.73|2.70
SYN flood (synthetic)|80|66.67|72.73|2.70
UDP flood (synthetic)|83.33|83.33|83.33|2.70
UDP scan (synthetic)|100|83.33|90.91|0
ACK scan (synthetic)|100|66.67|80|0
Tripwire (synthetic)|85.71|100|92.31|2.70

No labelled measurements here for slow, stealth, horizontal or distributed scans, ARP or SSH.
