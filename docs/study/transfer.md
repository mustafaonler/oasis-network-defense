# CTU-13 transfer check and agent routing · 2026-12-18

Garcia, Sebastian. Malware Capture Facility Project. [Scenario 12](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-53/detailed-bidirectional-flow-labels/capture20110819.binetflow) and [13](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-54/detailed-bidirectional-flow-labels/capture20110815-3.binetflow).
Save as 53.csv and 54.csv outside version control; run
`python scripts/review_study.py 53.csv 54.csv` from the repository root with appropriate paths.
SHA256 respectively:
- 1098f0addacedc321c7baefad63ef0d9a0f26630d0155087d37e8da770dd9f2e
- d1d8aaea885870c64615261bd78ebf569e7d5b41adab2a6f3008702f4ded4503

Positive/negative source windows: 319/718 and 11387/7558.
Five-second flow starts, not packet rates. From-Botnet vs From-Normal is
a source proxy, not a label for specific attacks. Not comparable to packet recall.
Counts below are TP / FP including review candidates.

Rule | 53 | 54
---|---:|---:
Baseline |13 / 2|0 / 4
Same metric at half threshold twice consecutively |23 / 5|1 / 5
Three times |17 / 3|0 / 4
Six identical active signatures at equal intervals |13 / 2|6 / 25

Exploratory only: no candidate improved recall without additional false positives across both captures. No enforcement change.

## Agent routing

High-confidence verified specialist confirmation with matching analyst and local critic:
use the local evidence template plus critic assessment. Stubbed no-retry path: two
provider calls instead of three. Conflict path still uses three. No measured
live latency, cost or quality advantage claimed. No changes to firewall decisions.
