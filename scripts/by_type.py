"""Offline family vs normal metrics. Never infer truth from predictions."""
import json
from pathlib import Path
from evaluate import evaluate

DOC = Path(__file__).resolve().parents[1] / "docs"
TRUTH = dict(unauthorized_inventory="port_scan", syn_abuse="syn_flood",
             udp_abuse="udp_flood", unauthorized_udp_inventory="udp_scan",
             unauthorized_ack_inventory="ack_scan", unauthorized_decoy_access="tripwire")


def metrics():
    rows = [json.loads(s) for s in (DOC/"extended/windows.jsonl").read_text().splitlines()]
    for scenario, kind in TRUTH.items():
        subset = [r for r in rows if not r["attack"] or r["id"].rsplit("-", 1)[0] == scenario]
        yield "synthetic", kind, evaluate([
            dict(attack=r["attack"], alert=r["kind"] == kind) for r in subset])["detection"]
    classes = json.loads((DOC/"study/packets.json").read_text())["classes"]
    real = []
    for key, n in classes.items():
        group, kind = key.split(":")
        if group in ("normal", "bot_icmp"):
            real.extend([dict(attack=group == "bot_icmp", alert=kind == "icmp_flood")] * n)
    yield "CTU52 proxy", "icmp_flood", evaluate(real)["detection"]


if __name__ == "__main__":
    for source, kind, result in metrics():
        print(source, kind, result)
