#!/usr/bin/env bash
# OASIS scenario: a normal user browses while one attacker escalates and changes IPs.
# Every phase is checked against the event log and the run ends with a PASS/FAIL report.
#
# Run on the Docker host, from anywhere:  bash scripts/scenario.sh [--keep]
#   --keep: do not clean up at the end, so the dashboard keeps showing the blocks.
# Needs the lab images (docker compose build). Never starts or stops Docker itself.
# Exit code: 0 all phases passed, 1 a phase failed, 2 Docker not reachable.
set -u
cd "$(dirname "$0")/.." || exit 2
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: keep container paths unchanged

# --keep: leave the final scene in place (blocks, user, 5 attackers) instead of
# cleaning up, so the dashboard still shows the blocked attackers after the run.
# The next run clears them again at the start, so re-running stays safe.
KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1

VICTIM=10.10.2.10
SETTLE=8                    # s: one 5 s sensor window plus detector/responder polling
NORMAL_TIME=30              # s of normal browsing before the attack starts
REPORT=()                   # phase|expected|actual|PASS or FAIL
FAILS=0

dc() { docker compose "$@"; }
say() { printf '\n== %s\n' "$*"; }

if ! docker version >/dev/null 2>&1; then
    echo "Docker is not reachable. Start Docker Desktop yourself, then run this again."
    exit 2
fi

# Time from the lab's own clock (the Windows clock can differ from the Docker VM's).
now() { dc exec -T responder python3 -c "import time; print(time.time())"; }
ip_of() { dc exec -T --index "$2" "$1" ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1; }

# Events of one source since an epoch, read-only: "attack_type action duration" per line.
events() {
    dc exec -T responder python3 -c "
import sqlite3, sys
db = sqlite3.connect('file:data/oasis.db?mode=ro', uri=True)
for t, a, d in db.execute('SELECT attack_type, action, duration_s FROM events '
                          'WHERE source_ip=? AND epoch>=? ORDER BY id', (sys.argv[1], float(sys.argv[2]))):
    print(t, a, d or 'manual')" "$1" "$2"
}

record() {   # phase, expected, actual, 1 = pass
    local status=PASS
    if [ "$4" != 1 ]; then status=FAIL; FAILS=$((FAILS + 1)); fi
    REPORT+=("$1|$2|$3|$status")
    echo "   $status: $3"
}

expect_block() {   # phase, ip, attack_type, since
    local got all
    all=$(events "$2" "$4")
    got=$(echo "$all" | awk -v t="$3" '$1 == t && $2 == "block" {print $1 " -> block " $3; exit}')
    if [ -n "$got" ]; then record "$1" "$3 block for $2" "$got" 1
    else record "$1" "$3 block for $2" "${all:-no event}" 0; fi
}

expect_quiet() {   # phase, since, ip...
    local phase=$1 since=$2 all="" ip
    shift 2
    for ip in "$@"; do all+=$(events "$ip" "$since" | sed "s/^/$ip /" | tr '\n' ';'); done
    if [ -z "$all" ]; then record "$phase" "no alert" "no alert" 1
    else record "$phase" "no alert" "$all" 0; fi
}

unblock_all() {
    local ip
    for ip in $(dc exec -T gateway nft list set inet oasis blocklist | grep -oE '10\.[0-9]+\.[0-9]+\.[0-9]+'); do
        dc exec -T responder python3 src/unblock.py "$ip" >/dev/null
    done
}

say "Setup: 5 attacker containers and a normal user"
dc up -d --scale attacker=5 >/dev/null 2>&1 || { echo "docker compose up failed"; exit 2; }
dc --profile scenario up -d user >/dev/null 2>&1 || { echo "user service failed"; exit 2; }
sleep 5
A1=$(ip_of attacker 1); A2=$(ip_of attacker 2); A3=$(ip_of attacker 3); A4=$(ip_of attacker 4)
A5=$(ip_of attacker 5)
U=$(ip_of user 1)
U_MAC=$(dc exec -T user cat /sys/class/net/eth0/address | tr -d '\r')
GW_IF=$(dc exec -T gateway ip -o -4 addr show | awk '/10\.10\.1\.254\//{print $2}')
GW_MAC=$(dc exec -T gateway cat "/sys/class/net/$GW_IF/address" | tr -d '\r')
echo "attackers: $A1 $A2 $A3 $A4 $A5 | user: $U ($U_MAC) | gateway: $GW_MAC"
unblock_all
sleep "$SETTLE"
T0=$(now)

say "Phase 0: normal browsing for ${NORMAL_TIME}s (user curls the victim every 1-3 s)"
T=$(now); sleep "$NORMAL_TIME"
expect_quiet "0 normal browsing" "$T" "$U" "$A1" "$A2" "$A3" "$A4" "$A5"

say "Phase 1: attacker ($A1) quick recon, 15 ports"
T=$(now); dc exec -T --index 1 attacker nmap -Pn -sS -p 1-15 "$VICTIM" >/dev/null; sleep "$SETTLE"
expect_quiet "1 recon, 15 ports" "$T" "$A1"

say "Phase 2: attacker ($A1) full scan, 100 ports"
T=$(now); dc exec -T --index 1 attacker nmap -Pn -sS -p 1-100 "$VICTIM" >/dev/null; sleep "$SETTLE"
expect_block "2 port scan" "$A1" port_scan "$T"

say "Phase 3: blocked, the attacker hops to a new IP ($A2) and sends one quiet probe to 3389"
T=$(now); dc exec -T --index 2 attacker hping3 -S -p 3389 -c 1 "$VICTIM" >/dev/null 2>&1; sleep "$SETTLE"
expect_block "3 IP hop, tripwire" "$A2" tripwire "$T"

say "Phase 4: two more IPs ($A3, $A4) split a scan, 10 ports each, no tripwire port"
T=$(now)
dc exec -T --index 3 attacker nmap -Pn -sS -p 30-39 "$VICTIM" >/dev/null &
dc exec -T --index 4 attacker nmap -Pn -sS -p 40-49 "$VICTIM" >/dev/null &
wait; sleep "$SETTLE"
expect_block "4 split scan (a)" "$A3" distributed_scan "$T"
expect_block "4 split scan (b)" "$A4" distributed_scan "$T"

say "Phase 5: the admin unblocks $A1, which starts a SYN flood (3000 SYN)"
dc exec -T responder python3 src/unblock.py "$A1" >/dev/null; sleep 2
T=$(now); dc exec -T --index 1 attacker hping3 -S -p 80 -c 3000 -i u1000 -q "$VICTIM" >/dev/null 2>&1; sleep "$SETTLE"
expect_block "5 SYN flood" "$A1" syn_flood "$T"

say "Phase 6: MITM attempt: $A5 tells the gateway that the user's IP ($U) is at its MAC"
dc exec -T --index 5 attacker ping -c 3 -i 0.5 "$VICTIM" >/dev/null   # its own traffic first
T=$(now)
dc exec -T --index 5 attacker python3 -c '
import sys
from scapy.all import ARP, Ether, sendp
gw_mac, user_ip, gw_ip = sys.argv[1:4]
sendp(Ether(dst=gw_mac) / ARP(op=2, psrc=user_ip, pdst=gw_ip, hwdst=gw_mac),
      iface="eth0", count=3, verbose=False)' "$GW_MAC" "$U" 10.10.1.254
sleep "$SETTLE"
expect_block "6 MITM, ARP spoof" "$A5" arp_spoof "$T"
for _ in 1 2 3 4 5; do   # the flushed entry is refilled at the user's next request
    entry=$(dc exec -T gateway ip neigh show "$U" | tr -d '\r')
    echo "$entry" | grep -q "$U_MAC" && break
    sleep 1
done
if echo "$entry" | grep -q "$U_MAC"; then record "6 gateway ARP repaired" "user at $U_MAC" "${entry:0:40}" 1
else record "6 gateway ARP repaired" "user at $U_MAC" "${entry:-no entry}" 0; fi

say "Phase 7: $A3 is unblocked and tries a stealth scan (nmap -sX, XMAS flags) to dodge the SYN rules"
dc exec -T responder python3 src/unblock.py "$A3" >/dev/null; sleep 2
T=$(now); dc exec -T --index 3 attacker nmap -Pn -sX -p 1-100 "$VICTIM" >/dev/null 2>&1; sleep "$SETTLE"
expect_block "7 stealth scan" "$A3" stealth_scan "$T"

say "Phase 8: $A4 is unblocked and launches an ICMP (ping) flood (1000 packets)"
dc exec -T responder python3 src/unblock.py "$A4" >/dev/null; sleep 2
T=$(now); dc exec -T --index 4 attacker hping3 -1 -c 1000 -i u1000 -q "$VICTIM" >/dev/null 2>&1; sleep "$SETTLE"
expect_block "8 ICMP flood" "$A4" icmp_flood "$T"

say "Phase 9: $A5 is unblocked and runs a UDP port scan (nmap -sU, 150 ports)"
dc exec -T responder python3 src/unblock.py "$A5" >/dev/null; sleep 2
T=$(now); dc exec -T --index 5 attacker nmap -Pn -n -sU -T5 --min-rate 800 --max-retries 0 -p 1-150 "$VICTIM" >/dev/null 2>&1; sleep "$SETTLE"
expect_block "9 UDP scan" "$A5" udp_scan "$T"

say "Phase 10: $A2 is unblocked and launches a UDP flood (1000 packets to one port)"
dc exec -T responder python3 src/unblock.py "$A2" >/dev/null; sleep 2
T=$(now); dc exec -T --index 2 attacker hping3 --udp -c 1000 -i u1000 -p 9999 -q "$VICTIM" >/dev/null 2>&1; sleep "$SETTLE"
expect_block "10 UDP flood" "$A2" udp_flood "$T"

say "Phase 11: $A3 is unblocked and scans slowly: 12 ports, pause, 12 more (each window under the limit)"
dc exec -T responder python3 src/unblock.py "$A3" >/dev/null; sleep 2
T=$(now)
dc exec -T --index 3 attacker nmap -Pn -n -sS -p 1000-1011 "$VICTIM" >/dev/null 2>&1
sleep "$SETTLE"                                      # a new sensor window, same 60 s sliding window
dc exec -T --index 3 attacker nmap -Pn -n -sS -p 2000-2011 "$VICTIM" >/dev/null 2>&1
sleep "$SETTLE"
expect_block "11 slow scan" "$A3" slow_scan "$T"

say "Phase 12: $A4 is unblocked and runs an ACK scan (nmap -sA, firewall mapping, 100 ports)"
dc exec -T responder python3 src/unblock.py "$A4" >/dev/null; sleep 2
T=$(now); dc exec -T --index 4 attacker nmap -Pn -n -sA -p 1-100 "$VICTIM" >/dev/null 2>&1; sleep "$SETTLE"
expect_block "12 ACK scan" "$A4" ack_scan "$T"

say "Phase 13: $A5 is unblocked and runs a horizontal scan (port 80 across 10.10.2.1-30)"
dc exec -T responder python3 src/unblock.py "$A5" >/dev/null; sleep 2
T=$(now); dc exec -T --index 5 attacker nmap -Pn -n -sS -p 80 10.10.2.1-30 >/dev/null 2>&1; sleep "$SETTLE"
expect_block "13 horizontal scan" "$A5" horizontal_scan "$T"

say "Throughout: the normal user"
expect_quiet "user never blamed" "$T0" "$U"
code=$(dc exec -T user curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://$VICTIM/")
if [ "$code" = 200 ]; then record "user can still browse" "HTTP 200" "HTTP $code" 1
else record "user can still browse" "HTTP 200" "HTTP $code" 0; fi

say "LLM agents (information only: blocks never depend on them), waiting 25 s"
sleep 25
dc exec -T responder python3 -c "
import sqlite3, sys
db = sqlite3.connect('file:data/oasis.db?mode=ro', uri=True)
ids = [r[0] for r in db.execute(\"SELECT id FROM events WHERE action='block' AND epoch>=?\", (float(sys.argv[1]),))]
for table in ('explanations', 'analyses'):
    labels = [r[0] or '' for i in ids for r in db.execute('SELECT model FROM %s WHERE event_id=?' % table, (i,))]
    ok = sum('(verified)' in m for m in labels)
    local = sum('local-consensus' in m for m in labels)   # agents agreed: local text by design
    print('%-12s %d block events, %d verified, %d local consensus, %d template fallback, %d not yet done'
          % (table, len(ids), ok, local, len(labels) - ok - local, len(ids) - len(labels)))" "$T0"

say "Report"
printf '%-24s | %-38s | %-40s | %s\n' "phase" "expected" "actual" "result"
printf '%s\n' "-------------------------+----------------------------------------+------------------------------------------+-------"
for line in "${REPORT[@]}"; do
    IFS='|' read -r p e a s <<<"$line"
    printf '%-24s | %-38s | %-40.40s | %s\n' "$p" "$e" "$a" "$s"
done

if [ "$KEEP" = 1 ]; then
    say "Kept the final scene (--keep): blocks, user and 5 attackers are still running."
    echo "   Remove the blocks from the dashboard, or run the script again to reset."
else
    say "Cleanup: unblock, stop the user, back to one attacker"
    echo "   (the test tidies up; OASIS itself only drops a block on timeout or a manual unblock)"
    unblock_all
    dc --profile scenario stop user >/dev/null 2>&1
    dc --profile scenario rm -f user >/dev/null 2>&1
    dc up -d --scale attacker=1 >/dev/null 2>&1
fi

if [ "$FAILS" -gt 0 ]; then echo "RESULT: $FAILS check(s) FAILED"; exit 1; fi
echo "RESULT: all checks PASSED"
