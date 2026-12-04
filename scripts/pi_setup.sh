#!/usr/bin/env bash
# Raspberry Pi setup for the CPS project (run ON the Pi, over SSH). Safe to rerun: each step skips what's done.
#   1 facts (model, OS, compiler, memory)      2 build packages        3 swap (1 GB RAM is not enough to build)
#   4 CPU governor = performance (persistent)  5 Ethernet 192.168.50.2 (direct cable to the PC; Wi-Fi stays for internet)
#   6 GitHub SSH key + clone the shared repo   7 build liboqs + optimized wolfSSL (45-90 min on a Pi 3 B+)
#   8 build mb_server/mb_poll                  9 loopback smoke test (plain Modbus + simulated sensor)
#
#   bash scripts/pi_setup.sh
#   PI_IP=192.168.60.2 bash scripts/pi_setup.sh     # a different Ethernet address
set -euo pipefail

PI_IP=${PI_IP:-192.168.50.2}
REPO=${REPO:-git@github.com:JValGLZ/cps-pqc-modbus.git}
DIR=${DIR:-$HOME/cps-pqc-modbus}
W=$HOME/pqc/install/wolfssl-5.6.3-oqs-sp
O=$HOME/pqc/install/liboqs-0.8.0
log() { printf '\n=== %s  (%s)\n' "$*" "$(date +%H:%M)"; }
die() { printf '\nSTOPPED: %s\n' "$*"; exit 1; }

log "1/9 facts"
MODEL=$(tr -d '\0' < /proc/device-tree/model 2>/dev/null || echo unknown)
. /etc/os-release
echo "model:  $MODEL"
echo "arch:   $(uname -m)   kernel $(uname -r)"
echo "OS:     $PRETTY_NAME"
echo "memory: $(free -m | awk '/^Mem:/{print $2}') MB RAM, $(free -m | awk '/^Swap:/{print $2}') MB swap"
echo "temp:   $(( $(cat /sys/class/thermal/thermal_zone0/temp) / 1000 )) C"
[ "$(uname -m)" = aarch64 ] || echo "NOTE: this is a 32-bit OS ($(uname -m)). It should still build, but a 64-bit OS matches the paper and our desktops better."

log "2/9 build packages"
PKGS="git build-essential cmake ninja-build autoconf automake libtool libssl-dev python3-venv openssl"
missing=""; for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"; done
if [ -n "$missing" ]; then sudo apt-get update -q && sudo apt-get install -y -q $missing; else echo "all present"; fi
sudo apt-get install -y -q bsdextrautils >/dev/null 2>&1 || true   # colrm for wolfSSL's configure (the build script also shims it)
echo "gcc: $(gcc -dumpfullversion)"
case $(gcc -dumpversion) in 1[3-9]*) echo "NOTE: gcc $(gcc -dumpversion) is newer than our desktops (10, 12). If wolfSSL fails on a warning, send Claude the error.";; esac

log "3/9 swap"
total=$(( $(free -m | awk '/^Mem:/{print $2}') + $(free -m | awk '/^Swap:/{print $2}') ))
if [ "$total" -lt 2500 ]; then
  if [ ! -f /swapfile ]; then
    sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile >/dev/null
  fi
  sudo swapon /swapfile 2>/dev/null || true
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi
echo "now $(free -m | awk '/^Swap:/{print $2}') MB swap"

log "4/9 CPU governor = performance"
if [ -d /sys/devices/system/cpu/cpu0/cpufreq ]; then
  sudo tee /etc/systemd/system/cpu-performance.service >/dev/null <<'UNIT'
[Unit]
Description=Set CPU governor to performance (CPS timing experiments)
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance > $g; done'
[Install]
WantedBy=multi-user.target
UNIT
  sudo systemctl daemon-reload && sudo systemctl enable --now cpu-performance.service >/dev/null 2>&1
  echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
else
  echo "no cpufreq interface; skipping"
fi

log "5/9 Ethernet $PI_IP (direct cable to the PC)"
if command -v nmcli >/dev/null && systemctl is-active -q NetworkManager; then
  CON=$(nmcli -t -f NAME,TYPE con show | awk -F: '$2=="802-3-ethernet"{print $1; exit}')
  [ -n "$CON" ] || { sudo nmcli con add type ethernet ifname eth0 con-name cps-eth >/dev/null; CON=cps-eth; }
  # never-default keeps internet on Wi-Fi; the cable only carries experiment traffic to the PC
  sudo nmcli con mod "$CON" ipv4.method manual ipv4.addresses "$PI_IP/24" ipv4.gateway "" ipv4.never-default yes ipv6.method disabled
  sudo nmcli con up "$CON" >/dev/null 2>&1 || echo "(cable not plugged in yet: the address is applied when it is)"
  echo "eth0 profile '$CON' -> $PI_IP/24, internet stays on Wi-Fi"
else
  echo "NetworkManager isn't running; tell Claude what 'cat /etc/os-release' says and I'll give the right commands."
fi

log "6/9 GitHub access + repo"
if [ ! -f ~/.ssh/id_ed25519 ]; then
  ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519 -C "cps-pi" >/dev/null
fi
out=$(ssh -T -o StrictHostKeyChecking=accept-new git@github.com 2>&1 || true)
if [[ $out != *"successfully authenticated"* ]]; then
  echo "Add this Pi's key to GitHub (Settings > SSH and GPG keys > New SSH key, title 'cps-pi'):"
  echo; cat ~/.ssh/id_ed25519.pub; echo
  die "then rerun: bash scripts/pi_setup.sh"
fi
echo "github ssh: ok"
if [ -d "$DIR/.git" ]; then git -C "$DIR" pull --rebase -q; else git clone -q "$REPO" "$DIR"; fi
git -C "$DIR" log --oneline -2

log "7/9 build liboqs + optimized wolfSSL (long: 45-90 min on a Pi 3 B+; log in ~/build_pqc.log)"
cd "$DIR"
if [ -f "$W/lib/libwolfssl.so" ] && [ -f "$O/lib/liboqs.so" ]; then
  echo "already built"
else
  # 1 GB of RAM: cap parallel compile jobs so the build doesn't run out of memory
  mkdir -p "$HOME/.cps-shim"
  printf '#!/bin/sh\nexec /usr/bin/ninja -j2 "$@"\n' > "$HOME/.cps-shim/ninja"; chmod +x "$HOME/.cps-shim/ninja"
  if ! PATH="$HOME/.cps-shim:$PATH" MAKEFLAGS=-j2 SP=1 stack/build_pqc.sh > ~/build_pqc.log 2>&1; then
    tail -25 ~/build_pqc.log; die "build failed. Send Claude the lines above (full log: ~/build_pqc.log)"
  fi
  tail -4 ~/build_pqc.log
fi
grep -q "^#define WOLFSSL_HAVE_SP_ECC" "$W/include/wolfssl/options.h" || die "$W is not an optimized (SP) build"

log "8/9 build mb_server / mb_poll"
make clean >/dev/null
make TLS=1 WOLFSSL_PREFIX="$W" OQS_PREFIX="$O" >/dev/null
LDD=$(ldd bin/mb_server)
case $LDD in *"not found"*) die "missing shared library: $LDD";; esac
echo "built: $(ls bin | tr '\n' ' ')"

log "9/9 loopback smoke test on the Pi (plain Modbus + simulated sensor)"
./bin/mb_server --port 1699 --sensor fake --sample-ms 200 --quiet & S=$!; sleep 1
./bin/mb_poll --port 1699 --count 50 --warmup 5 --period-ms 100 --out /tmp/pi_smoke.csv 2>&1 | grep -E "^mb_poll|rtt|misses" || true
kill $S; wait $S 2>/dev/null || true
[ "$(grep -c poll_rtt /tmp/pi_smoke.csv 2>/dev/null || echo 0)" = 50 ] || die "smoke test failed"
echo "temp now: $(( $(cat /sys/class/thermal/thermal_zone0/temp) / 1000 )) C"

cat <<EOF

Pi is ready. Next, from the DESKTOP (WSL), once the desktop runs have finished:
  1. Copy the shared certificates (both sides must trust the same CA):
       scp -r ~/cps-pqc-modbus/certs/out $USER@<pi-wifi-or-ethernet-ip>:~/cps-pqc-modbus/certs/
  2. Tell Claude, and send this output.
EOF
