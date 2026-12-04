#!/usr/bin/env bash
# PC master (this desktop, WSL) <-> Raspberry Pi field device(s) over the direct Ethernet cable.
# Run from the DESKTOP. It starts/stops the Modbus servers on the Pi over SSH, so it is one command.
#   0  checks: cable link (ping), SSH key login, same repo + binaries + certificates on the Pi
#   S  single-device deadline sweeps, C0 C1 C2 C3 at 1000/100/10/3 ms, Pi serving a (simulated) sensor  (~55 min)
#   M  multi-session, N = 1 2 4 8 16 slaves on the Pi, persistent + per-poll, 100 ms, C0 C1 C2 C3     (~70 min)
# The Pi's temperature and throttling flags are logged every 5 s during the run.
# Results: phase "PI", notes target=pi3;link=eth-direct;build=sp;net=<WSL networking mode>; pushed after each condition.
#
#   bash scripts/pi_experiments.sh                   # everything (~2 h)
#   QUICK=1 bash scripts/pi_experiments.sh           # short counts (~25 min)
#   PARTS=S CONDS="c1 c2" bash scripts/pi_experiments.sh
#   PARTS=S CONDS="c0 c2" PERIODS="100 10" bash scripts/pi_experiments.sh                  # only some periods
#   SENSOR=file:/run/cps/sensor.txt SENSOR_TAG=ds18b20 PARTS=S bash scripts/pi_experiments.sh  # real sensor on the Pi
#     (SENSOR is passed to mb_server --sensor; SENSOR_ARGS="--sample-ms 2000" adds more mb_server flags;
#      SENSOR_TAG goes into the notes as sensor=<tag>, so real-sensor runs are told apart from fake ones)
set -euo pipefail

DIR=${DIR:-$HOME/cps-pqc-modbus}
PI_IP=${PI_IP:-192.168.50.2}
PI=${PI:-cyber@$PI_IP}
PARTS=${PARTS:-"S M"}
CONDS=${CONDS:-"c0 c1 c2 c3"}
QUICK=${QUICK:-0}
W=$HOME/pqc/install/wolfssl-5.6.3-oqs-sp
O=$HOME/pqc/install/liboqs-0.8.0
SENSOR=${SENSOR:-fake}; SENSOR_ARGS=${SENSOR_ARGS:-}; SENSOR_TAG=${SENSOR_TAG:-fake}
# Networking mode goes into the notes: on WSL, "nat" adds Windows' address translation between master and Pi
# (it lost ~1% of new connections), "mirrored" does not; "native" = a Linux master without WSL.
if grep -qiE "microsoft|wsl" /proc/sys/kernel/osrelease; then NET=$(wslinfo --networking-mode 2>/dev/null || echo nat); else NET=native; fi
NOTES="--notes target=pi3;link=eth-direct;build=sp;net=$NET;sensor=$SENSOR_TAG"
log() { printf '\n=== %s  (%s)\n' "$*" "$(date +%H:%M)"; }
die() { printf '\nSTOPPED: %s\n' "$*"; exit 1; }
# The braces matter: with a plain "cd && cmd &", the backgrounded part keeps SSH's output open and ssh never returns.
pi() { ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new "$PI" "cd ~/cps-pqc-modbus && { $*
}"; }

spec() {   # condition -> "kem sig certdir" (empty for c0)
  case $1 in
    c0) echo "" ;;
    c1) echo "p256 ecdsa-p256 certs/out/ecdsa-p256" ;;
    c2) echo "kyber768 dilithium3 certs/out/dilithium3" ;;
    c3) echo "p384_kyber768 dilithium3 certs/out/dilithium3" ;;
    *) die "unknown condition $1" ;;
  esac
}

log "0/3 checks"
cd "$DIR" || die "no repo at $DIR"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "uncommitted changes in $DIR (git status). Commit or stash them first."
git pull --rebase -q
# reachability over the cable = a TCP connect to the Pi's SSH port (WSL's ping often lacks permission)
timeout 3 bash -c "</dev/tcp/$PI_IP/22" 2>/dev/null || die "can't reach $PI_IP over the cable.
  Windows: Settings > Network & internet > Ethernet > IP assignment > Manual, IPv4 192.168.50.1, mask 255.255.255.0, no gateway.
  Pi: 'ip -br addr show eth0' should show UP 192.168.50.2/24."
# link round-trip time for the record: WSL ping if permitted, else Windows ping.exe
PING=$(ping -c 20 -i 0.2 -W 1 "$PI_IP" 2>/dev/null || ping.exe -n 20 "$PI_IP" 2>/dev/null | tr -d '\r' || echo "ping unavailable")
echo "cable link: $(grep -Ei 'rtt|round-trip|average|minimum' <<<"$PING" || echo "reachable (no ping timing)")"
pi true 2>/dev/null || die "SSH to $PI needs a password. Run once:  ssh-copy-id $PI   (then rerun this script)"
pi "git pull --rebase -q" || die "git pull failed on the Pi"
pi "test -x bin/mb_server && test -x harness/slaves.sh" || die "Pi has no bin/mb_server; rerun pi_setup.sh on the Pi"
for c in $CONDS; do
  s=$(spec "$c"); [ -z "$s" ] && continue; set -- $s
  pi "test -f $3/server.key && test -f $3/ca.pem" || die "Pi is missing $3; copy certs: scp -r certs/out $PI:~/cps-pqc-modbus/certs/"
  cmp -s "$3/ca.pem" <(pi "cat $3/ca.pem") || die "$3/ca.pem differs between desktop and Pi; copy certs again (scp -r certs/out $PI:~/cps-pqc-modbus/certs/)"
done
pi "harness/slaves.sh stop" >/dev/null 2>&1 || true

# master build: same optimized build as the desktop runs
make clean >/dev/null
make TLS=1 WOLFSSL_PREFIX="$W" OQS_PREFIX="$O" >/dev/null
case $(ldd bin/mb_poll) in *wolfssl-5.6.3-oqs-sp*) echo "master linked to the optimized build" ;; *) die "master is not linked to the SP build" ;; esac

H=$(hostname); grep -qiE "microsoft|wsl" /proc/sys/kernel/osrelease && H="$H-wsl2"
STAMP=$(date +%H%M%S)
MAX_FAILED=${MAX_FAILED:-2}   # a run may have up to this many failed cycles (a slave stalled > 1 s and was reconnected); more = link problem
failed_polls() {   # [--over N] CSV files... -> prints "file: N failed cycles" for files with more than N failures (default 0)
  python3 - "$@" <<'PY'
import csv, sys
args = sys.argv[1:]; limit = 0
if args[:1] == ["--over"]: limit = int(args[1]); args = args[2:]
for f in args:
    try: rows = list(csv.DictReader(open(f)))
    except Exception: continue
    bad = sum(1 for r in rows if r.get("op") == "poll_resp" and "status=0;" not in r.get("notes", "") + ";")
    if bad > limit: print(f"{f}: {bad} failed cycles")
PY
}
save() {
  git add "results/raw/$H" docs/machines.md 2>/dev/null || true
  if git diff --cached --quiet; then return; fi
  # never save runs where the link dropped (cable pulled, Pi rebooted...): failed polls would pollute the results
  local new bad; new=$(git diff --cached --name-only --diff-filter=A -- '*.csv')
  if [ -n "$new" ]; then
    bad=$(failed_polls --over "$MAX_FAILED" $new)
    if [ -n "$bad" ]; then
      git reset -q
      die "more than $MAX_FAILED failed cycles in a run, so these results were NOT saved (link problem?):
$bad
Check the cable, delete the files listed above, and rerun this part (e.g. PARTS=M CONDS=\"${c:-c0}\")."
    fi
  fi
  git commit -q -m "$1"
  if git pull --rebase -q && git push -q; then echo "pushed: $1"; else echo "WARNING: push failed; committed locally, run 'git push' later"; fi
}

# Pi facts -> docs/machines.md (once)
if ! grep -q "^## $(pi hostname)" docs/machines.md 2>/dev/null; then
  pi "WOLFSSL_PREFIX=\$HOME/pqc/install/wolfssl-5.6.3-oqs-sp scripts/machine_info.sh" >> docs/machines.md && echo >> docs/machines.md
fi

# Pi temperature / throttling log (every 5 s), stopped and copied back at the end
# </dev/null and the file redirect matter: a background process that keeps SSH's input/output open makes ssh wait forever
pi "nohup sh -c 'while :; do echo \$(date +%s),\$(cat /sys/class/thermal/thermal_zone0/temp),\$(vcgencmd get_throttled 2>/dev/null | cut -d= -f2); sleep 5; done' > /tmp/pi_temp.csv 2>&1 < /dev/null & echo \$! > /tmp/pi_temp.pid"
echo "Pi temperature logger started"
finish() {
  pi "kill \$(cat /tmp/pi_temp.pid) 2>/dev/null; harness/slaves.sh stop" >/dev/null 2>&1 || true
  mkdir -p "results/raw/$H/$(date +%F)"
  { echo "unix_time,temp_millicelsius,throttled_flags"; pi "cat /tmp/pi_temp.csv"; } > "results/raw/$H/$(date +%F)/pi3-temperature-$STAMP.txt" 2>/dev/null || true
}
trap finish EXIT

start_slaves() {   # N cond -> start N servers on the Pi, ports 1600..
  local n=$1 c=$2 s; s=$(spec "$c")
  local tls=""; if [ -n "$s" ]; then set -- $s; tls="--kem $1 --certs $3"; fi
  # --bind: listen only on the cable address, so the servers are not reachable from home Wi-Fi
  # slaves' output goes to a file on the Pi, not back through SSH (otherwise ssh never returns)
  pi "harness/slaves.sh stop >/dev/null 2>&1; harness/slaves.sh start $n 1600 --cond $c $tls --sensor $SENSOR $SENSOR_ARGS --bind $PI_IP > /tmp/slaves.out 2>&1 < /dev/null; rc=\$?; cat /tmp/slaves.out; exit \$rc"
}
master_env() {     # cond -> env assignments for run_sweep / run_multi
  local c=$1 s; s=$(spec "$c")
  if [ -z "$s" ]; then echo "COND=c0"; else set -- $s; echo "COND=$c KEM=$1 SIG=$2 CERTS=$3"; fi
}

for part in $PARTS; do
  case $part in
  S)
    log "1/3 single-device deadline sweeps over the cable (1000/100/10/3 ms)"
    for c in $CONDS; do
      start_slaves 1 "$c"
      env $(master_env "$c") HOST="$PI_IP" PORT=1600 PHASE=PI QUICK="$QUICK" EXTRA="$NOTES" harness/run_sweep.sh
      pi "harness/slaves.sh stop" >/dev/null
      save "PI single-device sweeps over direct Ethernet ($H -> pi3): ${c^^}"
    done ;;
  M)
    log "2/3 multi-session over the cable: N = 1 2 4 8 16 slaves on the Pi"
    for c in $CONDS; do
      start_slaves 16 "$c"
      env $(master_env "$c") HOST="$PI_IP" BASEPORT=1600 PHASE=PI QUICK="$QUICK" EXTRA="$NOTES" harness/run_multi.sh
      pi "harness/slaves.sh stop" >/dev/null
      save "PI multi-session over direct Ethernet ($H -> pi3): ${c^^}, N = 1-16"
    done ;;
  *) die "unknown part $part (S or M)" ;;
  esac
done

log "3/3 summary"
finish; trap - EXIT
save "pi3 temperature log for the PI runs"
TMP=$(mktemp -d)
python3 - "$H" "$TMP" "$NET" "$SENSOR_TAG" <<'EOF'
import csv, glob, os, sys
host, out, net, sensor = sys.argv[1:5]
for f in glob.glob(f"results/raw/{host}/*/*.csv"):
    rows = list(csv.DictReader(open(f)))
    if not rows or rows[0]["phase"] != "PI": continue
    notes = rows[0]["notes"]
    mode = notes.split("net=")[1].split(";")[0] if "net=" in notes else "nat"   # runs before the tag existed were NAT
    stag = notes.split("sensor=")[1].split(";")[0] if "sensor=" in notes else "fake"   # older runs used the fake sensor
    if mode == net and stag == sensor:
        with open(os.path.join(out, os.path.basename(f)), "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
EOF
{
  echo "## Cable link (ping, desktop -> Pi)"; grep -Ei 'rtt|round-trip|packet loss|lost|average|minimum' <<<"$PING" || echo "(no ping timing available)"
  echo; echo "## PC master -> Pi over direct Ethernet (phase PI, networking: $NET, sensor: $SENSOR_TAG)"
  python3 harness/summarize.py "$TMP/*.csv"
  echo; echo "## Runs with failed polls (a slave timed out after 1 s; up to $MAX_FAILED per run allowed)"; bad=$(failed_polls "$TMP"/*.csv); echo "${bad:-none}"
  echo; echo "## Pi temperature (C): max $(tail -n +2 results/raw/$H/*/pi3-temperature-$STAMP.txt | awk -F, 'm<$2{m=$2} END{printf "%.1f", m/1000}'), throttled flags seen: $(tail -n +2 results/raw/$H/*/pi3-temperature-$STAMP.txt | cut -d, -f3 | sort -u | tr '\n' ' ')"
} | tee "$HOME/pi_summary.txt"
echo; echo "Done. Summary saved to ~/pi_summary.txt."
