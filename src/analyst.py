"""Local advisory agent. No network, model credentials or enforcement interface."""
import ipaddress
import json
import os
from collections import deque

from datetime import datetime

history = {}


def gate(proposal):
    """Only evidence-backed review requests are allowed, never commands."""
    if not isinstance(proposal, dict) or set(proposal) != {"action", "ports", "windows"}:
        return False
    return (proposal["action"] == "review" and type(proposal["windows"]) is int
            and proposal["windows"] == 3 and type(proposal["ports"]) is int
            and 10 <= proposal["ports"] < 20)


def observe(rec):
    ip = str(ipaddress.IPv4Address(rec["source_ip"]))
    now = datetime.fromisoformat(rec["window_end"]).timestamp()
    for key in list(history):
        if now - history[key][-1][0] > 60:
            del history[key]
    samples = history.setdefault(ip, deque(maxlen=3))
    if samples and now <= samples[-1][0]:
        return
    samples.append((now, rec.get("unique_ports", 0)))
    if now - samples[0][0] > 60:
        samples.popleft()
    proposal = {"action": "review", "ports": min(n for _, n in samples), "windows": len(samples)}
    if gate(proposal):
        return dict(proposal, ip=ip, epoch=now)


def publish(note, path):
    with open(path + ".tmp", "w") as out:
        json.dump(note, out)
    os.replace(path + ".tmp", path)
