"""Score paired, independently labeled observations without network access."""
import json
import sys


def score(rows):
    counts = dict(tp=0, fp=0, tn=0, fn=0)
    for expected, predicted in rows:
        if type(expected) is not bool or type(predicted) is not bool:
            raise ValueError("expected boolean labels")
        counts[("t" if expected == predicted else "f") + ("p" if predicted else "n")] += 1
    tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
    counts.update(precision=tp / (tp + fp) if tp + fp else None,
                  recall=tp / (tp + fn) if tp + fn else None,
                  f1=2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None)
    return counts


def evaluate(rows):
    if not rows:
        raise ValueError("empty evaluation")
    counts = score((r["attack"], r["alert"]) for r in rows)
    negatives = counts["fp"] + counts["tn"]
    counts.update(accuracy=(counts["tp"] + counts["tn"]) / len(rows),
                  false_positive_rate=counts["fp"] / negatives if negatives else None)
    result = {"detection": counts}
    for field in ("single_correct", "multi_correct"):
        if any(field in r for r in rows):
            if not all(type(r[field]) is bool for r in rows):
                raise ValueError("expected boolean ratings")
            result[field] = sum(r[field] for r in rows) / len(rows)
    if ("single_correct" in result) != ("multi_correct" in result):
        raise ValueError("agent ratings must be paired")
    return result


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf8") as source:
        print(json.dumps(evaluate([json.loads(line) for line in source if line.strip()]), indent=2))
