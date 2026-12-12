#!/usr/bin/env bash
# OASIS short demo (~2 min): one representative attack per family, for a presentation.
# A normal user browses throughout while four attackers each run a different attack:
#   1 port scan (recon)  2 stealth scan (evasion)  3 SYN flood (DoS)  4 real MITM (mitm.py).
# The blocks are left in place at the end so the dashboard keeps the final scene.
#
# Run on the Docker host, from anywhere:  bash scripts/demo.sh
# Needs the lab images (docker compose build). Never starts or stops Docker itself.
set -u
cd "$(dirname "$0")/.." || exit 2
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: keep container paths unchanged

VICTIM=10.10.2.10
SETTLE=8                    # s: one 5 s sensor window plus detector/responder polling
NORMAL_TIME=12             # s of normal browsing before the attacks start
MITM_TIME=14               # s the man in the middle runs (blocked after ~6 s)
REPORT=()
FAILS=0

dc() { docker compose "$@"; }
say() { printf '\n== %s\n' "$*"; }

if ! docker version >/dev/null 2>&1; then
    echo "Docker is not reachable. Start Docker Desktop yourself, then run this again."
    exit 2
fi

now() { dc exec -T responder python3 -c "import time; print(time.time())"; }
ip_of() { dc exec -T --index "$2" "$1" ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1; }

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

expect_quiet() {   # phase, since, ip
    local all
    all=$(events "$3" "$2" | tr '\n' ';')
    if [ -z "$all" ]; then record "$1" "no alert" "no alert" 1
    else record "$1" "no alert" "$all" 0; fi
}

unblock_all() {
    local ip
    for ip in $(dc exec -T gateway nft list set inet oasis blocklist 2>/dev/null | grep -oE '10\.[0-9]+\.[0-9]+\.[0-9]+'); do
        dc exec -T responder python3 src/unblock.py "$ip" >/dev/null
    done
}

# Wipe the old event history so the dashboard starts clean: only the hosts of
# this run appear, and the attackers show up one by one as each attack fires.
reset_history() {
    dc exec -T responder python3 -c "
import sqlite3
db = sqlite3.connect('data/oasis.db')
db.execute('DELETE FROM events')
db.commit(); db.close()" >/dev/null 2>&1
    dc exec -T responder sh -c ': > data/live.json' >/dev/null 2>&1 || true
}

say "Setup: 4 attackers and a normal user"
dc up -d --scale attacker=4 >/dev/null 2>&1 || { echo "docker compose up failed"; exit 2; }
dc --profile scenario up -d user >/dev/null 2>&1 || { echo "user service failed"; exit 2; }
sleep 5
A1=$(ip_of attacker 1); A2=$(ip_of attacker 2); A3=$(ip_of attacker 3); A4=$(ip_of attacker 4)
U=$(ip_of user 1)
U_MAC=$(dc exec -T user cat /sys/class/net/eth0/address | tr -d '\r')
GW_IF=$(dc exec -T gateway ip -o -4 addr show | awk '/10\.10\.1\.254\//{print $2}')
GW_MAC=$(dc exec -T gateway cat "/sys/class/net/$GW_IF/address" | tr -d '\r')
echo "attackers: $A1 $A2 $A3 $A4 | user: $U"
unblock_all
reset_history   # clean dashboard: no leftover attackers from earlier runs
sleep "$SETTLE"
T0=$(now)

say "Normal browsing for ${NORMAL_TIME}s (the user keeps working the whole time)"
T=$(now); sleep "$NORMAL_TIME"
expect_quiet "0 normal user" "$T" "$U"

say "Attack 1: $A1 runs a port scan (nmap, 100 ports)"
T=$(now); dc exec -T --index 1 attacker nmap -Pn -n -sS -p 1-100 "$VICTIM" >/dev/null 2>&1; sleep "$SETTLE"
expect_block "1 port scan" "$A1" port_scan "$T"

say "Attack 2: $A2 runs a stealth scan (nmap -sX, XMAS flags, evades the SYN rules)"
T=$(now); dc exec -T --index 2 attacker nmap -Pn -n -sX -p 1-100 "$VICTIM" >/dev/null 2>&1; sleep "$SETTLE"
expect_block "2 stealth scan" "$A2" stealth_scan "$T"

say "Attack 3: $A3 launches a SYN flood (denial of service)"
T=$(now); dc exec -T --index 3 attacker hping3 -S -p 80 -c 3000 -i u1000 -q "$VICTIM" >/dev/null 2>&1; sleep "$SETTLE"
expect_block "3 SYN flood" "$A3" syn_flood "$T"

say "Attack 4: real MITM - $A4 sits between the user ($U) and the gateway for ${MITM_TIME}s"
dc exec -T --index 4 attacker ping -c 2 -i 0.5 "$VICTIM" >/dev/null   # its own traffic first
T=$(now)
# mitm.py (attacker image) poisons both ARP caches every second and relays the user's
# traffic, so the dashboard shows the purple ARP dots, the MITM path and the tags.
# OASIS blocks it a few seconds in; timeout then stops it (Ctrl+C repairs the user's entry).
# The user browses every second meanwhile, so the relayed traffic stays visible.
dc exec -T user sh -c "for i in \$(seq 1 $((MITM_TIME + 2))); do curl -s -o /dev/null --max-time 2 http://$VICTIM/; sleep 1; done" >/dev/null 2>&1 &
BROWSE_PID=$!
dc exec -T --index 4 attacker timeout -s INT "$MITM_TIME" mitm.py "$U" 2>&1 | sed 's/^/   | /'
wait "$BROWSE_PID" 2>/dev/null
sleep "$SETTLE"
expect_block "4 MITM, ARP spoof" "$A4" arp_spoof "$T"
for _ in 1 2 3 4 5; do   # the flushed entry is refilled at the user's next request
    entry=$(dc exec -T gateway ip neigh show "$U" | tr -d '\r')
    echo "$entry" | grep -q "$U_MAC" && break
    sleep 1
done
if echo "$entry" | grep -q "$U_MAC"; then record "4 gateway ARP repaired" "user at $U_MAC" "${entry:0:40}" 1
else record "4 gateway ARP repaired" "user at $U_MAC" "${entry:-no entry}" 0; fi

say "Throughout: the normal user"
expect_quiet "user never blamed" "$T0" "$U"
code=$(dc exec -T user curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://$VICTIM/")
if [ "$code" = 200 ]; then record "user can still browse" "HTTP 200" "HTTP $code" 1
else record "user can still browse" "HTTP 200" "HTTP $code" 0; fi

say "Report"
printf '%-22s | %-32s | %-34s | %s\n' "phase" "expected" "actual" "result"
printf '%s\n' "-----------------------+----------------------------------+------------------------------------+-------"
for line in "${REPORT[@]}"; do
    IFS='|' read -r p e a s <<<"$line"
    printf '%-22s | %-32s | %-34.34s | %s\n' "$p" "$e" "$a" "$s"
done

say "Done: the four blocks are kept, so the dashboard keeps the final scene."
echo "   Remove the blocks from the dashboard, or run the script again to reset."
if [ "$FAILS" -gt 0 ]; then echo "RESULT: $FAILS check(s) FAILED"; exit 1; fi
echo "RESULT: all checks PASSED"
