"""Summarize saved pilot data without calling an API."""
import json
import statistics
from math import comb
from collections import Counter
import sys
from pathlib import Path
from evaluate import evaluate


def summarize(samples):
    usage = [call for sample in samples for call in sample["usage"]]
    known = [call for call in usage if call.get("total") is not None]
    if any(call["model"] != "gemini-3.5-flash-lite" for call in usage):
        raise ValueError("Pricing only covers Gemini 3.5 Flash-Lite")
    totals = {key: sum(call[key] for call in known)
              for key in ("prompt", "cached", "answer", "thinking", "total")}
    if totals["prompt"] + totals["answer"] + totals["thinking"] != totals["total"]:
        raise ValueError("Unaccounted tokens")
    # Standard text rates, USD per million, 2026-12-16. Not an invoice.
    dollars = ((totals["prompt"] - totals["cached"]) * .30 + totals["cached"] * .03
               + (totals["answer"] + totals["thinking"]) * 2.50) / 1_000_000
    success = [s for s in samples if not any("fallback" in m or m == "yedek" for m in s["models"])]
    errors = Counter(str(call["failure"]["status"]) for call in usage if "failure" in call)
    return dict(samples=len(samples), calls=len(usage), missing_usage=len(usage)-len(known),
                http_errors=dict(errors),
                tokens=totals, estimated_usd=round(dollars, 9),
                median_ms=statistics.median(s["ms"] for s in samples),
                no_fallback_median_ms=statistics.median(s["ms"] for s in success) if success else None,
                fallback_cases=len(samples)-len(success))


def paired_test(ratings):
    single = sum(r["single_correct"] and not r["multi_correct"] for r in ratings)
    multi = sum(r["multi_correct"] and not r["single_correct"] for r in ratings)
    n = single + multi
    tail = sum(comb(n, i) for i in range(min(single, multi)+1))
    return dict(single_only=single, multi_only=multi, ties=len(ratings)-n,
                exact_mcnemar_p=min(1.0, 2*tail/2**n) if n else None)


if __name__ == "__main__":
    root = Path(sys.argv[1])
    def read(name):
        return [json.loads(line) for line in (root / name).read_text(encoding="utf8").splitlines()]

    report = evaluate(read("windows.jsonl"))
    pairs = read("pairs.jsonl")
    ratings = read("ratings.jsonl")
    if [r["id"] for r in ratings] != [p["id"] for p in pairs]:
        raise ValueError("Unmatched ratings")
    for arm in ("single", "multi"):
        report[arm] = summarize([p[arm] for p in pairs])
        marks = [r[arm + "_correct"] for r in ratings]
        if not all(type(m) is bool for m in marks):
            raise ValueError("Expected boolean ratings")
        report[arm]["correct"] = sum(marks)
    report["paired"] = paired_test(ratings)
    print(json.dumps(report, indent=2))
