#!/usr/bin/env bash
# Quick per-poll test over the cable (~2 min). Nothing is saved to the repo.
# Plain Modbus (no TLS), 4 servers on the Pi, a new TCP connection every poll, 500 cycles = 2,000 connects.
# It counts failed connects and reads the Pi's TCP drop counters, so we can see WHERE connections get lost.
#   bash scripts/pp_test.sh
set -uo pipefail
DIR=${DIR:-$HOME/cps-pqc-modbus}; PI_IP=${PI_IP:-192.168.50.2}; PI=${PI:-cyber@$PI_IP}
N=${N:-4}; COUNT=${COUNT:-500}
pi() { ssh -o BatchMode=yes -o ConnectTimeout=5 "$PI" "cd ~/cps-pqc-modbus && { $*
}"; }
cd "$DIR" || exit 1
CTRS="TcpExtListenDrops TcpExtListenOverflows TcpExtPAWSPassive TcpExtTCPReqQFullDrop TcpExtTCPBacklogDrop TcpAttemptFails TcpRetransSegs"

echo "WSL networking mode: $(wslinfo --networking-mode 2>/dev/null || echo unknown)"
echo "desktop addresses:   $(ip -4 -br addr | awk '$1!="lo"{print $1, $3}' | tr '\n' ' ')"
timeout 3 bash -c "</dev/tcp/$PI_IP/22" 2>/dev/null || { echo "can't reach $PI_IP"; exit 1; }

pi "harness/slaves.sh stop >/dev/null 2>&1; harness/slaves.sh start $N 1600 --cond c0 --bind $PI_IP > /tmp/slaves.out 2>&1 < /dev/null" || { echo "slaves failed to start"; exit 1; }
before=$(pi "nstat -az $CTRS 2>/dev/null | awk 'NR>1{print \$1, \$2}'")
./bin/mb_poll --host "$PI_IP" --port 1600 --nservers "$N" --cond c0 --period-ms 100 --count "$COUNT" \
   --session per-poll --out /tmp/pp_test.csv 2> /tmp/pp_test.err | grep -E "cycle ms|connect  " || true
after=$(pi "nstat -az $CTRS 2>/dev/null | awk 'NR>1{print \$1, \$2}'")
pi "harness/slaves.sh stop" >/dev/null 2>&1

echo
echo "connects attempted:  $((N * COUNT))"
echo "connects failed:     $(grep -c 'transport: connect' /tmp/pp_test.err)"
echo "Pi TCP counters that rose during the test (none = the Pi never saw the lost connections):"
join <(sort <<<"$before") <(sort <<<"$after") | awk '$3>$2{printf "  %-24s +%d\n", $1, $3-$2; n++} END{if(!n) print "  none"}'
