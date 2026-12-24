#!/usr/bin/env python3
"""OASIS explainer v0: read-only agent that explains responder decisions.

Never touches the firewall. Reads block events from SQLite, sends only
numeric/enum fields to the LLM, stores the explanation next to the event.
Usage: python src/explainer.py [--mock] [--watch]
"""
import json
import os
import re
import sqlite3
import sys
import time

import policy
from retry import call_with_retry, gemini

DB_FILE = "data/oasis.db"
MODELS = {"gemini": os.environ.get("OASIS_MODEL", "gemini-3.5-flash-lite"),
          "anthropic": os.environ.get("OASIS_MODEL", "claude-haiku-5-5")}
NUM_KEYS = ("packet_count", "syn_count", "unique_ports", "unique_dst_ips",
            "syn_per_second")
# Present only for some events (tripwire sensor, distributed rule); missing ones are left out.
OPTIONAL_KEYS = ("failed_passwords", "auth_window_seconds",
                 "tripwire_hits", "stealth_ports", "icmp_count", "icmp_per_second",
                 "udp_count", "udp_per_second", "udp_ports",
                 "slow_scan_ports", "slow_scan_window_seconds", "ack_ports",
                 "target_unique_ports", "distributed_sources",
                 "gw_impersonation", "binding_conflicts", "arp_claimed_ips")
THRESHOLDS = {"port_scan": {"min_unique_ports": 20},
              "syn_flood": {"min_syn_per_second": 50},
              "tripwire": {"min_tripwire_hits": 1},
              "stealth_scan": {"min_stealth_ports": 20},
              "icmp_flood": {"min_icmp_per_second": 50},
              "udp_scan": {"min_udp_ports": 20},
              "udp_flood": {"min_udp_per_second": 50},
              "slow_scan": {"min_slow_scan_ports": 20},
              "ack_scan": {"min_ack_ports": 20},
              "ssh_bruteforce": {"min_failures": 5},
              "horizontal_scan": {"min_dst_hosts": 20},
              "distributed_scan": {"min_target_unique_ports": 20, "min_sources": 2,
                                   "min_ports_per_source": 3},
              "arp_spoof": {"min_forged_arp_claims": 1}}
SYSTEM = (
    "For dry-run, describe a simulation only. Never claim a block was applied. "
    "State the selected duration explicitly in seconds, or until manual release. "
    "Use the risk and selected duration, not an inferred intent, tool or service. "
    "Do not mention missing reviews. Avoid field names. "
    "You are a SOC assistant inside an autonomous network defense system. "
    "When review is present, summarize both verdicts in Turkish. Never claim consensus "
    "unless outcome is agree. Opinions cannot change the actual rule decision. "
    "You receive one event as JSON with numeric fields only. Explain in Turkish, "
    "in 3-4 short sentences, why the traffic was classified as this attack "
    "and why this block duration was chosen. Use ONLY the numbers given. "
    "The duration comes from repeat_rule: the risk level sets start_step_for_risk, "
    "and each prior_blocks_last_hour moves the source one step up ladder_seconds "
    "(applied_step is the result). Give that reason for the duration. "
    "tripwire_hits counts connection attempts to ports where no lab service runs. "
    "For stealth_scan (a NULL/FIN/XMAS scan), stealth_ports counts the distinct ports "
    "observed with those TCP flag combinations. "
    "For icmp_flood (a ping flood, denial of service), icmp_per_second is the rate of ICMP "
    "packets from one source and icmp_count is the total in the window. "
    "For udp_scan (a UDP port scan), udp_ports is the number of distinct UDP ports probed. "
    "For udp_flood (a UDP denial of service), udp_per_second is the rate of UDP packets and "
    "udp_count is the total; DNS lookups to the lab server are not counted in either. "
    "For slow_scan (a port scan spread over time), slow_scan_ports is the number of distinct "
    "ports the source probed over slow_scan_window_seconds, while staying under the one-window "
    "limit each window (unique_ports). "
    "For ack_scan, ack_ports is the number of distinct ports hit "
    "with ACK-only packets. For horizontal_scan, unique_dst_ips is how many distinct hosts the "
    "source probed. "
    "For distributed_scan, target_unique_ports is the number of distinct ports of one "
    "target probed by distributed_sources sources together, and unique_ports is this "
    "source's share. "
    "For arp_spoof, gw_impersonation counts forged ARP "
    "claims of the gateway's address, binding_conflicts counts claims of an address "
    "another host was using, and arp_claimed_ips is how many addresses were claimed. "
    "Do not invent facts, do not give commands, do not suggest actions."
)


def load_env(path=".env"):
    if os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def open_db():
    db = sqlite3.connect(DB_FILE, timeout=10)
    db.execute("CREATE TABLE IF NOT EXISTS explanations ("
               "event_id INTEGER PRIMARY KEY, ts TEXT, model TEXT, text TEXT)")
    db.commit()
    return db


def pending(db):
    return db.execute(
        "SELECT id, ts, source_ip, attack_type, risk, action, duration_s, mode, "
        "evidence, epoch FROM events WHERE action='block' AND id NOT IN "
        "(SELECT event_id FROM explanations) ORDER BY id").fetchall()


def build_payload(row, repeat=None):
    # ip is read for the local repeat count only; it never goes into the payload.
    _id, ts, ip, atype, risk, action, dur, mode, ev = row[:9]
    ev = json.loads(ev) if ev else {}
    evidence = {k: ev[k] for k in NUM_KEYS + OPTIONAL_KEYS if ev.get(k) is not None}
    p = {"attack_type": atype, "risk": risk, "action": action, "mode": mode,
         "block_duration_seconds": dur if dur else "until_manual_unblock",
         "evidence": evidence,
         "rule_threshold": THRESHOLDS.get(atype, {})}
    if repeat is not None:
        p["repeat_rule"] = repeat
    return p


def template_text(p):
    from specialist import rule_opinion
    kind = p["attack_type"]
    if kind in THRESHOLDS:
        why = " ".join(rule_opinion(kind, p)["reasons"])
    else:
        why = "Bu olay için doğrulanmış eşik bilgisi yok."
    d = p["block_duration_seconds"]
    dur = "elle kaldırılana kadar" if d == "until_manual_unblock" else f"{d} saniye"
    r = p.get("repeat_rule")
    step = ""
    if r:
        step = (f" Son saatte aynı modda {r['prior_blocks_last_hour']} önceki karar var. "
                f"Başlangıç basamağı: {r['start_step_for_risk']}, seçilen basamak: {r['applied_step']}.")
    action = ("Simülasyon: gerçek engelleme yapılmadı. Önerilen süre"
              if p.get("mode") == "dry-run" else "Engelleme kararı için seçilen süre")
    return f"{kind}: {why} Risk: {p['risk']}.{step} {action}: {dur}."


def llm_text_gemini(p, model):
    from google import genai
    from google.genai import types
    # v1beta: on the v1 API (google-genai 3.x default) some models reject system_instruction.
    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"],
                         http_options=types.HttpOptions(timeout=20000, api_version="v1beta"))
    r = gemini.generate(client,
        model=model, contents=json.dumps(p),
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM, max_output_tokens=4000, temperature=0))
    if not r.text:
        raise ValueError("empty response")
    reason = str(r.candidates[0].finish_reason) if r.candidates else ""
    if "STOP" not in reason:
        raise ValueError("incomplete response: " + reason)
    return r.text.strip()


def llm_text_anthropic(p, model):
    import anthropic
    client = anthropic.Anthropic(timeout=20)
    msg = client.messages.create(
        model=model, max_tokens=400, system=SYSTEM,
        messages=[{"role": "user", "content": json.dumps(p)}])
    return msg.content[0].text.strip()


def pick_provider():
    if os.environ.get("GEMINI_API_KEY"):
        return "gemini" if gemini.available() else None
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "anthropic"
    return None


WINDOW_SECONDS = 5


def allowed_numbers(p):
    nums = {float(WINDOW_SECONDS)}
    for v in p["evidence"].values():
        if isinstance(v, (int, float)):
            nums.add(float(v))
    for v in p["rule_threshold"].values():
        nums.add(float(v))
    d = p["block_duration_seconds"]
    if isinstance(d, (int, float)):
        nums.add(float(d))
        nums.add(d / 60)
    r = p.get("repeat_rule")
    if r:
        for k in ("prior_blocks_last_hour", "start_step_for_risk", "applied_step"):
            nums.update((float(r[k]), float(r[k] + 1)))   # 0-based or 1-based step
        for s in r["ladder_seconds"]:
            if isinstance(s, (int, float)):
                nums.update((float(s), s / 60))
        w = r["repeat_window_seconds"]
        nums.update((float(w), w / 60, w / 3600))          # seconds, minutes, hours
    return nums


def verify(text, p):
    """Return the numbers in text that the evidence does not back."""
    allowed = allowed_numbers(p)
    bad = []
    for tok in re.findall(r"\d+(?:[.,]\d+)?", text):
        val = float(tok.replace(",", "."))
        if not any(abs(val - a) < 1e-9 for a in allowed):
            bad.append(tok)
    return bad


def explain(p, mock):
    provider = None if mock else pick_provider()
    if provider is None:
        return "mock", template_text(p)
    model = MODELS[provider]
    retried = False
    try:
        fn = llm_text_gemini if provider == "gemini" else llm_text_anthropic
        raw, retried = call_with_retry(fn, p, model)   # one retry on HTTP 5xx / timeout
        text = raw.replace("`", "").replace("**", "")
    except Exception as e:
        again = ", tekrar denendi" if getattr(e, "oasis_retried", False) else ""
        label = "mock(fallback) [retry]" if retried or again else "mock(fallback)"
        return label, template_text(p) + f" [LLM hatasi: {type(e).__name__}{again}]"
    bad = verify(text, p)
    if bad:
        label = "mock(fallback) [retry]" if retried else "mock(fallback)"
        return label, template_text(p) + " [Dogrulama basarisiz, kanitta olmayan sayilar: " + ", ".join(bad) + "]"
    if p.get("mode") == "dry-run":
        duration = p["block_duration_seconds"]
        missing = (isinstance(duration, int) and
                   not re.search(rf"\b{duration}\s*(?:saniye|sn\b)", text, re.I))
        if missing or re.search(r"engellen(?:di|miş)|uygulan(?:dı|mış)|bloklan(?:dı|mış)|"
                                r"bloke edil(?:di|miş)|nmap|kesinlikle", text, re.I):
            return "mock(fallback)" + (" [retry]" if retried else ""), template_text(p)
        text = "Simülasyon: gerçek engelleme yapılmadı. " + text
    return f"{provider}:{model} (verified)" + (" [retry]" if retried else ""), text


def run_once(db, mock):
    for row in pending(db):
        repeat = policy.repeat_rule(db, row[2], row[7], row[9], row[4], row[6])
        p = build_payload(row, repeat)
        model, text = explain(p, mock)
        db.execute("INSERT INTO explanations VALUES (?,?,?,?)",
                   (row[0], time.strftime("%Y-%m-%dT%H:%M:%S"), model, text))
        db.commit()
        dur = row[6] if row[6] else "manual"
        print(f"\n#{row[0]} {row[1]} {row[3]} risk={row[4]} -> {row[5]} {dur} [{row[7]}]")
        print("Kanıt:", json.dumps(p["evidence"]))
        print(f"Açıklama [{model}]: {text}", flush=True)


def main():
    load_env()
    mock = "--mock" in sys.argv
    db = open_db()
    run_once(db, mock)
    while "--watch" in sys.argv:
        time.sleep(2)
        run_once(db, mock)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Stopped.")
