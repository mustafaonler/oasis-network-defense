"""Consume only the victim's dedicated OpenSSH failure stream."""
from collections import defaultdict, deque
from datetime import datetime, timezone
import ipaddress
import re
import time

failures = defaultdict(deque)
LAB = ipaddress.ip_network("10.10.1.64/26")
FAILED = re.compile(r"Failed password for .+ from ([0-9.]+) port [0-9]+ ssh2(?: \[preauth\])?")


def check(line, now=None):
    match = FAILED.fullmatch(line.strip())
    if not match:
        return []
    try:
        ip = ipaddress.IPv4Address(match[1])
    except ValueError:
        return []
    if ip not in LAB:
        return []
    now = time.monotonic() if now is None else now
    times = failures[ip]
    while times and now - times[0] >= 60:
        times.popleft()
    times.append(now)
    if len(times) < 5:
        return []
    times.clear()
    return [{"time": datetime.now(timezone.utc).isoformat(), "source_ip": str(ip),
             "attack_type": "ssh_bruteforce", "reason": "60 saniyede 5 başarısız SSH parola doğrulaması",
             "evidence": {"failed_passwords": 5, "auth_window_seconds": 60}}]
