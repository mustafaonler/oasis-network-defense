# Evaluation protocol

## Yapılacaklar — gerçek trafikle doğrulama

- [ ] OASIS kurallarıyla eşleşen, bağımsız etiketli paket kayıtlarını seç; normal trafiği de dahil et.
- [ ] Ayrı test kayıtlarında saldırı türüne göre recall, kaçırılan olaylar ve yanlış alarmları ölç.
- [ ] Aynı olaylarda tek ajan ve çoklu ajan açıklamalarını daha geniş, kör değerlendirmeyle karşılaştır.
- [ ] API hata oranını, yeniden denemeleri, yerel yanıta dönüşü, gecikmeyi ve maliyeti raporla.

Use one independently labeled observation per JSONL line, including quiet
windows and missed incidents. Keep the unit fixed within a run (for example,
one source and one aligned five-second window). Do not derive ground truth
from alerts. Score longer-window and authentication experiments separately.
Record commit, configuration, sample size and time range alongside each run.

`python scripts/evaluate.py observations.jsonl` reports TP, FP, TN, FN,
precision, recall and F1. Undefined ratios are null. Example **format only**:

```json
{"attack":true,"alert":false}
{"attack":false,"alert":false}
```

For a separate paired agent study, present the same evidence to a generalist
alone and to the explainer plus routed specialist. Fix model version and
sampling settings. Randomize answer order and hide system identity. Rate each
answer correct only if it identifies the cause, explains the decision and
contains no unsupported claim. Include fallbacks; report their frequency,
latency and cost separately. Add boolean fields `single_correct` and
`multi_correct` to every paired row for the two accuracy proportions.
These measure explanation quality, not detection improvement. Do not extrapolate
detection metrics from a sample selected only from alerts.

The historical lab measurements are not a complete labeled dataset. No
population accuracy or agent advantage is claimed.

## 2026-12-16 pilot (base 2f062e6 + working tree parallel coordinator)

Run `python scripts/pilot.py NEW_DIRECTORY` offline. The six scenario families
use fixed intent labels, not model predictions. Each row is one independent
synthetic 5-second source window; no actual traffic or time series was captured.
This is a deliberately mixed challenge set with known rule boundaries, not
a representative or external holdout. Only the single-source detector is
measured, not sensor extraction, history, authentication or enforcement.
The [73 windows](pilot/windows.jsonl) yielded TP 28, TN 33, FP 4, FN 8;
accuracy 83.56%, precision 87.50%, recall 77.78%, F1 82.35%, FPR 4/37 = 10.81%.
False positives: authorized inventory, reconnect burst, media session and
stale service configuration. Eight missed positives were spread across
five families. These samples cannot estimate production alarm frequency.

### Paired explanation study

`python scripts/pilot.py NEW_DIRECTORY --live` makes billable calls using
configured Gemini 3.5 Flash-Lite (temperature 0). First positive example
per family, fresh temporary DB, dry-run, no prior blocks, randomized arm order.
Standalone explainer versus coordinator with specialist, analyst and critic.
No changes to the live event store. Review new outputs separately; never
reuse old ratings. [Responses and usage](pilot/pairs.jsonl) and
[case judgments](pilot/ratings.jsonl) can be rescored offline using
`python scripts/pilot_summary.py docs/pilot`.

One assistant reviewer, randomized presentation without arm labels; wording
revealed team identity, so this was not fully blind or independently validated.
Credit required correct cause, policy duration rationale and no unsupported
claims. Selecting a duration is valid; claiming a block was applied in
dry-run is not. Both passed 2/6 including templates, 2/3 on fully model-backed
pairs. Multi added explicit uncertainty about intent but did not improve
the binary score. Results do not establish equivalence or superiority.

| Arm | Fallback cases | Median ms all / no fallback | Calls with usage / attempts | Input / output | Estimated USD |
|---|---:|---:|---:|---:|---:|
| Single | 2/6 | 3247.5 / 5295.5 | 4/7 | 2919 / 504 | 0.0021357 |
| Multi | 3/6 | 2466.5 / 3929 | 11/19 | 5843 / 1072 | 0.0044329 |

Two HTTP 503 retries were logged. Client errors also occurred; exact cause
unknown. Missing usage is **not** zero cost. The totals include only returned
metadata, not an invoice. [Standard text prices](https://ai.google.dev/gemini-api/docs/pricing#gemini-3.5-flash-lite):
USD 0.30/1M input, 2.50/1M output including reasoning. No cached or reasoning
tokens reported. Different fallback rates confound latency and cost.
For the three fully model-backed pairs, compare the same rows in both arms.

## External flow validation and extended study — 2026-12-16

### CTU-13 external validity

Source: [Stratosphere Laboratory, CTU-13](https://www.stratosphereips.org/datasets-ctu13).
Use the detailed bidirectional flow tables, not packet captures. Under
`https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-ID/detailed-bidirectional-flow-labels/`
replace ID with the capture number below. Save each file as ID.csv and run
`python scripts/ctu_validation.py 47.csv 48.csv 52.csv 51.csv` (Python 3.11+).
Checksums and per-capture metrics: [ctu-results.json](ctu-results.json).

| Scenario / ID | Table | Windows | TP | FN | FP raw → priority |
|---|---|---:|---:|---:|---:|
| 6 / 47 | capture20110816.binetflow | 1865 | 0 | 716 | 3 → 1 |
| 7 / 48 | capture20110816-2.binetflow | 226 | 0 | 12 | 0 → 0 |
| 11 / 52 | capture20110818-2.binetflow | 249 | 8 | 39 | 0 → 0 |
| 10 / 51 | capture20110818.binetflow | 4664 | 88 | 1553 | 2 → 0 |

Group flow starts by source and aligned five-second interval. Use only
From-Botnet vs From-Normal labels; omit ambiguous, background, inbound,
non-TCP/UDP/ICMP and nonnumeric TCP/UDP destination ports. Count flow
starts (TCP with source S flag, UDP or ICMP), **not packet rates**. Enable
horizontal detection. Do not infer missing packet flags, authentication
activity or lab service exclusions. No source addresses sent to Gemini.

Micro totals: 2,416 positive and 4,588 negative windows. Raw TP/FP/TN/FN
96/5/4583/2320; precision 95.05%, recall 3.97%, F1 7.63%, accuracy 66.80%.
All true positives were ICMP. Botnet origin does not imply a specific
OASIS attack; this tests transfer to a different task, not field accuracy.
In particular, the TCP/UDP-only exploratory pass found no positives.

The review queue flags isolated horizontal observations separately; a repeat
from the same source and mode within 60 seconds is priority. Other alert types
retain priority. Raw FPR 5/4588 (0.109%), priority FPR 1/4588 (0.022%).
No lost TP here, but no positive horizontal alerts were observed, so safety
for those events is unproven. Only five false positives; windows within a
capture are correlated. Do not suppress detector output or change firewall
decisions from this result. Live triage uses event times, not flow starts.

### Extended paired pilot

[Raw outputs](extended/pairs.jsonl) · [Ratings](extended/ratings.jsonl) ·
[Summary](extended/summary.json). As above, add `--extended` to the live
command. First two detected positive synthetic examples per family; 12
pairs, not 12 independent families. Six reuse the original evidence.
Same model, randomized execution order, one assistant reviewer; system
identity can be inferred. Explicit duration required in addition to cause,
policy reasoning and no unsupported claim. This stricter exploratory rubric
precludes direct before/after quality claims. Includes local substitutions.

| Arm | Pass | Any fallback | Median ms | Reported tokens | USD estimate |
|---|---:|---:|---:|---:|---:|
| Single | 7/12 | 2/12 | 1479.5 | 10240 | 0.0060706 |
| Multi | 8/12 | 9/12 | 7148 | 19969 | 0.0129471 |

Two pairs favored single, three favored multi, seven tied. Exploratory
two-sided exact McNemar p=1.00; insufficient evidence of superiority.
Both arms used local final text twice. Of 56 application attempts, 15
returned HTTP 503 UNAVAILABLE (high demand); 41 reported token counts.
No 4xx reproduced; the previous ClientError lacked status metadata.
Rates from the pilot above; no invoice inference. After collecting these
outputs we added a duration check and widened the dry-run language guard.
Offline regression uses the 24 saved final texts, not a fresh model study.
