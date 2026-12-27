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

## Blinded re-rating of archived explanations

[Card order and judgments](blind.jsonl): 22 pairs from extended, study (partial), pilot.
One separate AI reviewer with no prior chat saw 44 shuffled cards, zero-based,
with type, evidence and text only. Strip bracketed LLM error suffixes and
sentences beginning “İki görüş” through the next period. No IDs, models,
run, prior ratings or timing. Wording can still leak identity.
Pass requires matching cause and observation, correct explicit duration
(1800 seconds for floods, 300 otherwise), policy justification via risk,
step or no prior blocks, and no unsupported claims or actual enforcement.
Includes local substitutions. Not human validation or a new live experiment.

First pair per ID in listed run order: single 8/15, multi 9/15;
2 single-only, 3 multi-only, 10 ties (exact McNemar p=1).
Including repeated cases both scored 11/22. Three extra unique cases
are false alerts; judging rule explanations does not establish malicious intent.
Different run versions and six synthetic families limit generalization.

## Historical API telemetry

Run `python scripts/archive_report.py` offline. All 22 pairs, including repeats.
Latency per explanation including retries and fallback, nearest-rank p95.
Failures per application attempt, not per case. Unknown attempts lack both
usage and error metadata; failure percentages are lower bounds.

Arm | Attempts | 503 / 429 | Unknown | Recorded failure | Median / p95 ms | Fallback cases | Tokens | Estimated USD
---|---:|---:|---:|---:|---:|---:|---:|---:
Single |25|2 / 1|3|12.00%|1479.5 / 9175|6|16328|0.0099034
Multi |74|14 / 0|8|18.92%|6040.5 / 17199|14|34773|0.0224109

Historical pilot assumptions for Gemini 3.5 Flash-Lite: USD 0.30 input and
2.50 output per million tokens. Only returned usage counted, not a bill.
Runs used different instrumentation; no new paid requests were made.
