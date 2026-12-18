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
from retry import call_with_retry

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
    "probed with TCP flag combinations a real connection never uses, done to map open "
    "ports while dodging the SYN rules. "
    "For icmp_flood (a ping flood, denial of service), icmp_per_second is the rate of ICMP "
    "packets from one source and icmp_count is the total in the window. "
    "For udp_scan (a UDP port scan), udp_ports is the number of distinct UDP ports probed. "
    "For udp_flood (a UDP denial of service), udp_per_second is the rate of UDP packets and "
    "udp_count is the total; DNS lookups to the lab server are not counted in either. "
    "For slow_scan (a port scan spread over time), slow_scan_ports is the number of distinct "
    "ports the source probed over slow_scan_window_seconds, while staying under the one-window "
    "limit each window (unique_ports). "
    "For ack_scan (nmap -sA, firewall mapping), ack_ports is the number of distinct ports hit "
    "with ACK-only packets. For horizontal_scan, unique_dst_ips is how many distinct hosts the "
    "source probed. "
    "For distributed_scan, target_unique_ports is the number of distinct ports of one "
    "target probed by distributed_sources sources together, and unique_ports is this "
    "source's share. "
    "For arp_spoof (a man-in-the-middle attempt), gw_impersonation counts forged ARP "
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
    e, t = p["evidence"], p["rule_threshold"]
    if p["attack_type"] == "port_scan":
        why = (f"Tek bir 5 saniyelik pencerede {e['unique_ports']} farklı porta SYN "
               f"gönderildi (eşik {t.get('min_unique_ports')}). Normal kullanımda "
               "bu sayı 1-3 civarındadır, bu yüzden port taraması sayıldı.")
    elif p["attack_type"] == "syn_flood":
        why = (f"{e['unique_ports']} porta saniyede {e['syn_per_second']} SYN "
               f"gönderildi (eşik {t.get('min_syn_per_second')} SYN/sn). "
               "Tek porta bu hız SYN Flood belirtisidir.")
    elif p["attack_type"] == "tripwire":
        why = (f"Tek bir 5 saniyelik pencerede tuzak portlara {e.get('tripwire_hits')} "
               f"bağlantı denemesi yapıldı (eşik {t.get('min_tripwire_hits')}). Bu portlarda "
               "laboratuvarda hiçbir servis çalışmadığı için deneme yoklama sayıldı.")
    elif p["attack_type"] == "stealth_scan":
        why = (f"Tek bir 5 saniyelik pencerede {e.get('stealth_ports')} farklı port NULL/FIN/XMAS "
               f"bayraklarıyla yoklandı (eşik {t.get('min_stealth_ports')}). Normal bir bağlantı bu "
               "bayrak birleşimlerini kullanmaz; bu, SYN kurallarından kaçmaya çalışan gizli bir "
               "tarama (reconnaissance) belirtisidir.")
    elif p["attack_type"] == "icmp_flood":
        why = (f"Tek bir kaynaktan saniyede {e.get('icmp_per_second')} ICMP paketi gönderildi "
               f"(pencerede toplam {e.get('icmp_count')}, eşik {t.get('min_icmp_per_second')} ICMP/sn). "
               "Normal bir tanılama ping'i bu hıza ulaşmaz; bu bir ping seli (ICMP flood) belirtisidir.")
    elif p["attack_type"] == "udp_scan":
        why = (f"Tek bir 5 saniyelik pencerede {e.get('udp_ports')} farklı UDP portu yoklandı "
               f"(eşik {t.get('min_udp_ports')}). Lab DNS sorguları sayılmadığı için normal trafik "
               "neredeyse hiç UDP portu yoklamaz; bu bir UDP port taraması belirtisidir.")
    elif p["attack_type"] == "udp_flood":
        why = (f"Tek bir kaynaktan saniyede {e.get('udp_per_second')} UDP paketi gönderildi "
               f"(pencerede toplam {e.get('udp_count')}, eşik {t.get('min_udp_per_second')} UDP/sn). "
               "Bu hacim normal trafikle açıklanamaz; bu bir UDP sel (flood) saldırısı belirtisidir.")
    elif p["attack_type"] == "slow_scan":
        why = (f"Son {e.get('slow_scan_window_seconds')} saniyede tek kaynak toplam "
               f"{e.get('slow_scan_ports')} farklı portu yokladı (eşik {t.get('min_slow_scan_ports')}), "
               "her pencerede tek seferlik eşiğin altında kalarak. Taramayı zamana yayarak gizlemeye "
               "çalışan yavaş bir port taramasıdır.")
    elif p["attack_type"] == "ack_scan":
        why = (f"Tek bir 5 saniyelik pencerede {e.get('ack_ports')} farklı port yalnızca ACK "
               f"bayraklı paketlerle yoklandı (eşik {t.get('min_ack_ports')}). Gerçek bir bağlantı "
               "bare ACK'i yalnızca konuştuğu porta gönderir; bu, güvenlik duvarı kurallarını "
               "haritalamaya yönelik bir ACK taramasıdır (nmap -sA).")
    elif p["attack_type"] == "ssh_bruteforce":
        why = (f"{e['auth_window_seconds']} saniyede {e['failed_passwords']} başarısız SSH parola "
               "denemesi görüldü. Bu, hesabın ele geçirildiğini göstermez.")
    elif p["attack_type"] == "horizontal_scan":
        why = (f"Tek bir 5 saniyelik pencerede tek kaynak {e.get('unique_dst_ips')} farklı hedef "
               f"host'u yokladı (eşik {t.get('min_dst_hosts')}). Normal trafik tek bir host ile "
               "konuşur; bu, bir servisin hangi makinede olduğunu bulmaya yönelik yatay taramadır.")
    elif p["attack_type"] == "distributed_scan":
        why = (f"Tek bir 5 saniyelik pencerede {e.get('distributed_sources')} kaynak aynı hedefin "
               f"toplam {e.get('target_unique_ports')} farklı portunu yokladı (eşik "
               f"{t.get('min_target_unique_ports')}); bu kaynağın payı {e.get('unique_ports')} port. "
               "Tarama kaynaklara bölündüğü için tek tek eşiğin altında kalsa da dağıtık tarama sayıldı.")
    elif p["attack_type"] == "arp_spoof":
        why = (f"Tek bir 5 saniyelik pencerede sahte ARP mesajları görüldü: gateway adresini "
               f"sahiplenme {e.get('gw_impersonation')}, başka bir cihazın adresini sahiplenme "
               f"{e.get('binding_conflicts')} (eşik {t.get('min_forged_arp_claims')}). Bu, trafiği "
               "araya girerek okumaya yönelik bir ortadaki adam (MITM) girişimidir.")
    else:
        why = "Kural eşiği aşıldı."
    d = p["block_duration_seconds"]
    dur = "elle kaldırılana kadar" if d == "until_manual_unblock" else f"{d // 60} dakika"
    r = p.get("repeat_rule")
    if r is None:
        return f"{why} Risk seviyesi {p['risk']}, kaynak {dur} engellendi."
    if r["prior_blocks_last_hour"] == 0:
        step = (f"Kaynak son 1 saatte engellenmemişti, bu yüzden risk seviyesinin "
                f"başlangıç basamağı ({r['start_step_for_risk']}) uygulandı.")
    else:
        step = (f"Kaynak son 1 saatte {r['prior_blocks_last_hour']} kez daha engellendiği "
                f"için başlangıç basamağı {r['start_step_for_risk']} yerine "
                f"{r['applied_step']} uygulandı.")
    return f"{why} Risk seviyesi {p['risk']}. {step} Kaynak {dur} engellendi."


def llm_text_gemini(p, model):
    from google import genai
    from google.genai import types
    # v1beta: on the v1 API (google-genai 3.x default) some models reject system_instruction.
    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"],
                         http_options=types.HttpOptions(timeout=20000, api_version="v1beta"))
    r = client.models.generate_content(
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
        return "gemini"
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
    try:
        fn = llm_text_gemini if provider == "gemini" else llm_text_anthropic
        raw, retried = call_with_retry(fn, p, model)   # one retry on HTTP 5xx / timeout
        text = raw.replace("`", "").replace("**", "")
    except Exception as e:
        again = ", tekrar denendi" if getattr(e, "oasis_retried", False) else ""
        return "mock(fallback)", template_text(p) + f" [LLM hatasi: {type(e).__name__}{again}]"
    bad = verify(text, p)
    if bad:
        return "mock(fallback)", template_text(p) + " [Dogrulama basarisiz, kanitta olmayan sayilar: " + ", ".join(bad) + "]"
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
