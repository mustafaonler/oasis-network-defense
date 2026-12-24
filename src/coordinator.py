"""Single-worker advisory pipeline. Only fixed enums and numbers cross the LLM boundary."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
from ipaddress import IPv4Address

import analyst as local_analyst
import math
import sqlite3
import time

import explainer
import policy
import specialist
from retry import call_with_retry, log_failure

PROMPT = """Independently assess the event against its thresholds and prior block counts.
Do not assume past blocks prove intent. Consider benign alternatives. Return only JSON
{"verdict":"confirm|uncertain|disagree","reason":"short Turkish explanation"}.
Use only supplied numbers, no addresses, commands or actions."""
LABEL = {"confirm": "destekliyor", "uncertain": "belirsiz", "disagree": "katılmıyor"}


def setup(db):
    db.execute("""CREATE TABLE IF NOT EXISTS collaboration (
        event_id INTEGER PRIMARY KEY, status TEXT, stage TEXT, messages TEXT, updated REAL)""")
    db.commit()


def memory(db, row):
    return dict(db.execute("""SELECT attack_type, count(*) FROM events
        WHERE source_ip=? AND mode=? AND epoch>? AND epoch<? AND action='block'
        GROUP BY attack_type""", (row[2], row[7], row[9]-3600, row[9])).fetchall())


def analyst(payload, mock):
    provider = None if mock else specialist.pick_provider()
    count = 0
    if provider:
        try:
            model = specialist.model_for(provider)
            def request():
                nonlocal count
                count += 1
                return specialist.call_llm(provider, model, PROMPT, payload)
            raw, _ = call_with_retry(request)
            result = json.loads(raw)
            reason = result["reason"]
            if (result["verdict"] not in LABEL or not isinstance(reason, str)
                    or not 1 <= len(reason.strip()) <= 500 or specialist.unbacked([reason], payload)):
                raise ValueError("unsupported opinion")
            return result["verdict"], reason, model, count
        except Exception as exc:
            log_failure("analyst", exc)
    n = sum(payload["history"].values())
    return ("uncertain", f"Son saatte {n} önceki engel var. Geçmiş tek başına niyet kanıtı değil.",
            "yedek" if provider else "yerel", count)


def critic(kind, payload, opinion, verdict):
    reference = specialist.rule_opinion(kind, payload)["verdict"]
    if "disagree" in (opinion["verdict"], verdict) or reference != "confirm":
        return "conflict", "Kural ve değerlendirmeler çelişiyor. Yanlış alarm olasılığını inceleyin."
    if "uncertain" in (opinion["verdict"], verdict) or opinion["risk_opinion"] != "keep":
        return "review", "Niyet veya risk konusunda belirsizlik var. Analist incelemesi önerilir."
    return "agree", "İki görüş de kuralı destekliyor. Bu, kötü niyeti tek başına kanıtlamaz."


def calls(label):
    return int("(verified)" in label or "fallback" in label) + int("retry" in label or "retried" in label)


def process(db, row, mock=False):
    eid, _, ip, kind, risk, _, dur, mode, raw, epoch = row
    messages = []
    started = time.monotonic()

    def save(stage, status="running"):
        if messages:
            messages[-1]["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        db.execute("INSERT OR REPLACE INTO collaboration VALUES(?,?,?,?,?)",
                   (eid, status, stage, json.dumps(messages, ensure_ascii=False), time.time()))
        db.commit()
        return time.monotonic()

    def send(sender, target, text, start, model="yerel", attempts=0, duration=None):
        messages.append(dict(sender=sender, target=target, text=text, model=model,
                             ms=duration if duration is not None else round((time.monotonic()-start)*1000),
                             calls=attempts))

    start = save("Coordinator")
    if kind not in specialist.AGENTS or risk != policy.RISK[kind] or mode not in ("enforce", "dry-run"):
        raise ValueError("invalid event")
    repeat = policy.repeat_rule(db, ip, mode, epoch, risk, dur)
    p = explainer.build_payload(row, repeat)
    ev = p["evidence"]
    if not all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in ev.values()):
        raise ValueError("invalid evidence")
    send("Coordinator", "Memory", f"{specialist.AGENTS[kind]} seçildi. İlgili geçmiş aranıyor.", start)
    start = save("Memory")
    history = {k: n for k, n in memory(db, row).items() if k in specialist.AGENTS}
    summary = ", ".join(f"{k}: {n}" for k, n in history.items()) or "önceki engel yok"
    send("Memory", "Analyst", "Aynı kaynak · son saat: " + summary, start)
    payload = specialist.build_payload(kind, ev, risk, repeat)
    start = save(specialist.AGENTS[kind] + " + Analyst")

    def independent_review():
        begin = time.monotonic()
        result = analyst(dict(payload, history=history), mock)
        return result, round((time.monotonic() - begin) * 1000)

    # Keep SQLite writes on the coordinator thread and preserve trace order.
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(independent_review)
        agent, model, op = specialist.analyze(kind, ev, mock, risk, repeat)
        send(agent, "Critic", LABEL[op["verdict"]] + " · " + " ".join(op["reasons"]), start, model, calls(model))
        if not pending.done():
            save("Analyst")
        (verdict, reason, source, count), elapsed = pending.result()
    send("Analyst", "Critic", LABEL[verdict] + " · " + reason, start, source, count, elapsed)
    start = save("Critic")
    outcome, assessment = critic(kind, payload, op, verdict)
    send("Critic", "Coordinator", assessment, start)
    start = save("Coordinator")
    p["review"] = dict(specialist=op["verdict"], analyst=verdict, outcome=outcome)
    send("Coordinator", "Explainer", f'Uzman: {LABEL[op["verdict"]]} · Analist: {LABEL[verdict]}', start)
    start = save("Explainer")
    if outcome == "agree" and op["confidence"] == "high" and "(verified)" in model:
        label, explanation = "local-consensus", explainer.template_text(p)
    else:
        label, explanation = explainer.explain(p, mock)
    explanation += " " + assessment
    send("Explainer", "Panel", explanation, start, label, calls(label))
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")
    with db:
        db.execute("INSERT OR IGNORE INTO analyses VALUES (?,?,?,?,?,?,?,?)",
                   (eid, ts, agent, model, op["verdict"], op["confidence"], op["risk_opinion"],
                    json.dumps(op["reasons"], ensure_ascii=False)))
        db.execute("INSERT OR IGNORE INTO explanations VALUES (?,?,?,?)", (eid, ts, label, explanation))
        save(outcome, "done")


def review_notice(folder, mock=False):
    """One advisory call per minute at most; never send identifiers or write alerts."""
    source = folder / "advice.json"
    output = folder / "assessment.json"
    if not source.is_file() or (output.exists() and time.time() - output.stat().st_mtime < 60):
        return
    with source.open() as f:
        note = json.loads(f.read(512))
    if not 0 <= time.time() - note["epoch"] < 60:
        return
    proposal = {k: note[k] for k in ("action", "ports", "windows")}
    if not local_analyst.gate(proposal):
        return
    ip = str(IPv4Address(note["ip"]))
    provider = None if mock else specialist.pick_provider()
    if not provider:
        return
    payload = {"minimum_unique_ports": note["ports"], "windows": note["windows"], "seconds": 60}
    start = time.monotonic()
    try:
        raw = specialist.call_llm(provider, specialist.model_for(provider),
            'Review recurring activity below the alert threshold. Return JSON only: '
            '{"pattern":"recurring|inconclusive","alternative":"maintenance|monitoring|unknown"}. '
            'Select a possible benign explanation, not a fact.', payload)
        result = json.loads(raw)
        pattern = {"recurring": "Tekrarlanan etkinlik", "inconclusive": "Yetersiz kanıt"}[result["pattern"]]
        alternative = {"maintenance": "Planlı bakım olabilir.", "monitoring": "Rutin izleme olabilir.",
                       "unknown": "Neden belirlenemedi."}[result["alternative"]]
        text = pattern + " · " + alternative
    except Exception as exc:
        log_failure("review_notice", exc)
        text = "Model yanıtı doğrulanamadı; yerel öneri geçerli."
    temp = output.with_suffix(".tmp")
    temp.write_text(json.dumps(dict(ip=ip, epoch=note["epoch"], text=text,
                                    ms=round((time.monotonic()-start)*1000))), encoding="utf8")
    os.replace(temp, output)


def run_once(db, mock=False):
    rows = db.execute("""SELECT id,ts,source_ip,attack_type,risk,action,duration_s,mode,evidence,epoch
        FROM events WHERE action='block' AND id NOT IN
        (SELECT event_id FROM collaboration WHERE status IN ('done','error'))
        AND (id NOT IN (SELECT event_id FROM analyses) OR id NOT IN
        (SELECT event_id FROM explanations)) ORDER BY id LIMIT 20""").fetchall()
    for row in rows:
        try:
            process(db, row, mock)
        except sqlite3.Error:
            raise
        except Exception as exc:
            print("Review failed", row[0], type(exc).__name__, flush=True)
            db.execute("UPDATE collaboration SET status='error',stage='Hata' WHERE event_id=?", (row[0],))
            db.commit()


if __name__ == "__main__":
    explainer.open_db().close()
    db = specialist.open_db()
    setup(db)
    while True:
        try:
            run_once(db)
        except sqlite3.OperationalError:
            db.rollback()
            print("Waiting for event database", flush=True)
        try:
            review_notice(Path("data"))
        except (OSError, KeyError, ValueError, TypeError):
            print("Invalid or unavailable advisory record", flush=True)
        time.sleep(2)
