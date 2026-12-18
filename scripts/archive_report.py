"""Rescore masked judgments and aggregate historical API telemetry offline."""
import json
from math import ceil
from pathlib import Path
from pilot_summary import paired_test, summarize

ROOT = Path(__file__).resolve().parents[1] / "docs"


def read(path):
    return [json.loads(line) for line in (ROOT/path).read_text(encoding="utf8").splitlines()]


def report():
    pairs = {(run, p["id"]): p for run in ("extended", "study", "pilot")
             for p in read(run + "/pairs.jsonl")}
    ratings = read("study/blind.jsonl")
    if list(pairs) != [(r["run"], r["id"]) for r in ratings]:
        raise ValueError("Mismatched pairs")
    primary = list({r["id"]: r for r in reversed(ratings)}.values())
    out = {"unique": paired_test(primary), "all": paired_test(ratings)}
    for arm in ("single", "multi"):
        samples = [p[arm] for p in pairs.values()]
        stats = summarize(samples)
        failures = sum(stats["http_errors"].values())
        stats.update(unique_pass=sum(r[arm+"_correct"] for r in primary),
                     all_pass=sum(r[arm+"_correct"] for r in ratings),
                     unknown=sum("failure" not in u and u.get("total") is None
                                 for s in samples for u in s["usage"]),
                     recorded_failure_rate=failures/stats["calls"],
                     p95_ms=sorted(s["ms"] for s in samples)[ceil(.95*len(samples))-1])
        out[arm] = stats
    return out


if __name__ == "__main__":
    print(json.dumps(report(), indent=2))
