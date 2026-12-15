# Evaluation protocol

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
