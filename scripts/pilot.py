"""Offline synthetic windows. --live additionally submits six paired Gemini cases."""
import argparse
import json
import random
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import detector
import coordinator as c
from retry import diagnostic
from evaluate import evaluate

MODEL = "gemini-3.5-flash-lite"
# Labels describe scenario intent, not the detector's output. Each value is a
# separate 5-second observation, not a time series or a packet generator.
SCENARIOS = [
    ("authorized_inventory", False, "unique_ports", [3, 5, 8, 12, 16, 25]),
    ("unauthorized_inventory", True, "unique_ports", [24, 9, 17, 31, 45, 60]),
    ("service_reconnect", False, "syn_count", [4, 18, 39, 80, 165, 290]),
    ("syn_abuse", True, "syn_count", [410, 125, 230, 300, 580, 970]),
    ("media_session", False, "udp_count", [6, 33, 105, 155, 210, 380]),
    ("udp_abuse", True, "udp_count", [520, 190, 265, 395, 750, 900]),
    ("authorized_udp_monitor", False, "udp_ports", [1, 2, 4, 7, 12, 16]),
    ("unauthorized_udp_inventory", True, "udp_ports", [36, 12, 23, 32, 48, 70]),
    ("session_acks", False, "ack_ports", [1, 3, 6, 9, 11, 15]),
    ("unauthorized_ack_inventory", True, "ack_ports", [28, 11, 18, 33, 41, 75]),
    ("stale_service_config", False, "tripwire_hits", [0, 0, 0, 0, 0, 1]),
    ("unauthorized_decoy_access", True, "tripwire_hits", [3, 1, 2, 4, 5, 7]),
    ("idle", False, "packet_count", [0]),
]


def observations():
    for scenario, attack, field, values in SCENARIOS:
        for i, n in enumerate(values):
            syn = n if field in ("unique_ports", "syn_count", "tripwire_hits") else 0
            udp = n if field in ("udp_ports", "udp_count") else 0
            ev = dict(packet_count=n, syn_count=syn, unique_ports=int(bool(syn)),
                      unique_dst_ips=int(bool(n)), syn_per_second=syn / 5,
                      udp_count=udp, udp_per_second=udp / 5, udp_ports=int(bool(udp)))
            ev[field] = n
            alert = detector.check(dict(ev, source_ip="192.0.2.1", window_end="synthetic"))
            yield dict(id=f"{scenario}-{i}", attack=attack, evidence=ev,
                       alert=bool(alert), kind=alert["attack_type"] if alert else None)


def paired(case):
    from google.genai.models import Models
    original = Models.generate_content
    usage = []

    def measured(client, *args, **kwargs):
        entry = {"model": kwargs["model"]}
        usage.append(entry)
        try:
            response = original(client, *args, **kwargs)
        except Exception as exc:
            entry["failure"] = diagnostic(exc)
            raise
        u = response.usage_metadata
        if u:
            entry.update(prompt=u.prompt_token_count, cached=u.cached_content_token_count or 0,
                         answer=u.candidates_token_count or 0, thinking=u.thoughts_token_count or 0,
                         total=u.total_token_count)
        return response

    kind = case["kind"]
    risk = c.policy.RISK[kind]
    duration = c.policy.LADDER[c.policy.START_STEP[risk]]
    row = (1, "pilot", "192.0.2.1", kind, risk, "block", duration, "dry-run",
           json.dumps(case["evidence"]), 5000)
    results = {}
    with tempfile.TemporaryDirectory() as folder, patch.object(Models, "generate_content", measured):
        path = str(Path(folder) / "pilot.db")
        with patch.object(c.specialist, "DB_FILE", path), patch.object(c.explainer, "DB_FILE", path):
            c.explainer.open_db().close()
            db = c.specialist.open_db()
        try:
            c.setup(db)
            db.execute("CREATE TABLE events(source_ip,mode,action,epoch,attack_type)")
            repeat = c.policy.repeat_rule(db, row[2], row[7], row[9], risk, duration)
            for arm in random.sample(["single", "multi"], 2):
                usage.clear()
                start = time.monotonic()
                if arm == "single":
                    label, text = c.explainer.explain(c.explainer.build_payload(row, repeat), False)
                    models = [label]
                else:
                    c.process(db, row)
                    trace = json.loads(db.execute("SELECT messages FROM collaboration").fetchone()[0])
                    models = [trace[i]["model"] for i in (2, 3, 6)]
                    text = trace[-1]["text"]
                results[arm] = dict(text=text, models=models, usage=usage.copy(),
                                    ms=round(1000 * (time.monotonic() - start)))
        finally:
            db.close()
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--extended", action="store_true", help="Two positive alerts per family")
    parser.add_argument("--all-alerts", action="store_true", help="All detected windows, including false positives")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    out = args.output
    out.mkdir(exist_ok=True, parents=True)
    rows = list(observations())
    with (out / "windows.jsonl").open("w", encoding="utf8") as f:
        for row in rows:
            print(json.dumps(row), file=f)
    print(evaluate(rows))
    if args.live:
        if (c.specialist.pick_provider() != "gemini" or c.specialist.model_for("gemini") != MODEL
                or c.explainer.MODELS["gemini"] != MODEL):
            raise SystemExit("Expected configured Gemini 3.5 Flash-Lite")
        path = out / "pairs.jsonl"
        done = {json.loads(line)["id"] for line in path.read_text(encoding="utf8").splitlines()} if args.resume else set()
        with path.open("a" if args.resume else "x", encoding="utf8") as f:
            selected = {}
            for row in rows:
                if (args.all_alerts or row["attack"]) and row["alert"]:
                    selected.setdefault(row["kind"], []).append(row)
            for i in range(max(map(len, selected.values())) if args.all_alerts else (2 if args.extended else 1)):
                for cases in selected.values():
                    if len(cases) <= i:
                        continue
                    row = cases[i]
                    if row["id"] in done:
                        continue
                    while not c.specialist.gemini.available():
                        time.sleep(1)
                    pair = paired(row)
                    print(json.dumps(dict(id=row["id"], **pair), ensure_ascii=False), file=f, flush=True)
                    print(row["id"], [len(v["usage"]) for v in pair.values()])
                    quotas = [call["failure"]["indicators"] for arm in pair.values()
                              for call in arm["usage"] if call.get("failure", {}).get("status") == 429]
                    if any("PerMinute" not in tags or "PerDay" in tags for tags in quotas):
                        raise SystemExit("Quota reached; incomplete run")
                    if quotas:
                        time.sleep(65)
                    elif args.all_alerts:
                        time.sleep(25)
                    elif args.extended:
                        time.sleep(12)
