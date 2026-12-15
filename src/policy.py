#!/usr/bin/env python3
"""OASIS block policy: the action ladder shared by the responder and the agents.

No firewall code here, so the LLM agents can import it without loading nft logic.
"""

# tripwire: one probe of a port with no service is clear intent but thin evidence,
# so it starts at the lowest step; repeats escalate on the ladder.
# distributed_scan: a coordinated scan, but each source's own evidence is small
# (3+ ports), so it also starts low and escalates on repeats.
# arp_spoof: a forged ARP claim is unambiguous and enables a man-in-the-middle
# (reading or changing other hosts' traffic), so it starts at the 30-minute step.
# stealth_scan: NULL/FIN/XMAS probing is reconnaissance like port_scan (mapping open
# ports while trying to dodge SYN-based rules), so it shares the same medium start.
# icmp_flood: a ping flood is a denial-of-service attack like syn_flood, so it is high.
# udp_scan: reconnaissance like port_scan (medium). udp_flood: a denial of service (high).
# slow_scan: a port scan spread over time, reconnaissance like port_scan (medium).
# ack_scan / horizontal_scan: both reconnaissance like port_scan (medium).
RISK = {"ssh_bruteforce": "high",
        "port_scan": "medium", "syn_flood": "high", "tripwire": "medium",
        "distributed_scan": "medium", "arp_spoof": "high", "stealth_scan": "medium",
        "icmp_flood": "high", "udp_scan": "medium", "udp_flood": "high",
        "slow_scan": "medium", "ack_scan": "medium", "horizontal_scan": "medium"}
START_STEP = {"medium": 0, "high": 1}
LADDER = [300, 1800, None]   # seconds; None = until removed manually
REPEAT_WINDOW = 3600         # seconds: a repeat offender escalates


def prior_blocks(db, ip, mode, epoch):
    """Blocks of this source in the REPEAT_WINDOW before epoch, as the responder counts them."""
    return db.execute(
        "SELECT COUNT(*) FROM events WHERE source_ip=? AND action='block' "
        "AND mode=? AND epoch>? AND epoch<?",
        (ip, mode, epoch - REPEAT_WINDOW, epoch)).fetchone()[0]


def repeat_rule(db, ip, mode, epoch, risk, duration_s):
    """Numeric facts behind a block's duration. Safe to send to an LLM: no IP in it."""
    return {
        "prior_blocks_last_hour": prior_blocks(db, ip, mode, epoch),
        "start_step_for_risk": START_STEP.get(risk, 0),
        "applied_step": LADDER.index(duration_s or None),
        "ladder_seconds": [s or "until_manual_unblock" for s in LADDER],
        "repeat_window_seconds": REPEAT_WINDOW,
    }
