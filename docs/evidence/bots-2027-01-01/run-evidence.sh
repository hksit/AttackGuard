#!/bin/bash
# Live test of the bot defence: real nginx, real sshd, real iptables, real TCP connections.
# Everything runs inside two private network namespaces with no route to the internet. Needs root, nginx-light,
# openssh-server, sshpass. Usage: run-evidence.sh <output folder>
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../../.." && pwd); OUT=${1:-$HERE}; W=$(mktemp -d); chmod 755 "$W"
S="ip netns exec ag-srv"; B="ip netns exec ag-net"; PIDS=()
AG="$S env PYTHONPATH=$ROOT PYTHONUNBUFFERED=1 python3 -m attackguard -c $W/attackguard.json"
trap 'kill "${PIDS[@]}" 2>/dev/null; nginx -p $W -c $W/nginx.conf -s stop 2>/dev/null; ip netns del ag-srv; ip netns del ag-net; userdel anna 2>/dev/null; rm -rf "$W"' EXIT
ip netns add ag-srv; ip netns add ag-net
ip link add veth-s netns ag-srv type veth peer name veth-n netns ag-net
$S ip link set lo up; $S ip addr add 93.184.200.1/24 dev veth-s; $S ip link set veth-s up; $S ip route add default dev veth-s
$B ip link set veth-n up; $B ip route add 93.184.200.0/24 dev veth-n
for a in 185.220.101.45 45.155.205.33 80.94.95.10 51.15.1.1 $(seq -f 45.9.20.%g 1 10); do $B ip addr add $a/32 dev veth-n; done
mkdir -p $W/www $W/logs; echo hello > $W/www/index.html
cat > $W/nginx.conf <<N
pid $W/n.pid; error_log $W/logs/e.log; events {}
http { access_log $W/logs/access.log combined; server { listen 93.184.200.1:80; root $W/www;
 location = /login { return 401; } } }
N
$S nginx -p $W -c $W/nginx.conf
useradd -M anna; echo "anna:Correct-Horse-9" | chpasswd
ssh-keygen -q -t ed25519 -N '' -f $W/hk; mkdir -p /run/sshd; : > $W/logs/auth.log
( $S /usr/sbin/sshd -D -e -p 22 -h $W/hk -o ListenAddress=93.184.200.1 -o PasswordAuthentication=yes -o UsePAM=no -o PidFile=none 2>&1 \
  | while IFS= read -r l; do echo "$(date -u +%FT%TZ) srv sshd[1]: $l"; done >> $W/logs/auth.log ) 2>/dev/null & PIDS+=($!)
cat > $W/attackguard.json <<J
{"data_dir": "$W", "sources": [{"name":"website","type":"web_access","path":"$W/logs/access.log"},
 {"name":"ssh","type":"linux_auth","path":"$W/logs/auth.log"}], "file_integrity": {"paths": []},
 "hardening": {"interval_hours": 0}, "response": {"firewall": "iptables"}, "bot_defence": {"ban_minutes": [1, 1440]}}
J
bot() { $B python3 "$HERE/lab-bots.py" "$@"; }
ssh_try() { $B sshpass -p "$2" ssh -b $1 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 -o NumberOfPasswordPrompts=1 -o LogLevel=ERROR anna@93.184.200.1 echo logged in 2>&1 | tail -1; }
run() { echo; echo "\$ $*"; "$@"; }

{ echo "### 1. Default (suggest): nothing is blocked"
  $AG watch --no-dashboard > $W/w0.log 2>&1 & P=$!; sleep 2
  bot passwords 185.220.101.45 40; sleep 1; kill $P; wait $P 2>/dev/null
  $AG scan | cut -c1-200; echo "firewall DROP rules: $($S iptables -S INPUT | grep -c DROP)"
} > $OUT/1-suggest.txt 2>&1
rm -f $W/attackguard.db*; : > $W/logs/access.log
{ echo "### 2. Turn on automatic defence"; echo '$ attackguard bots auto'; $AG bots auto; } > $OUT/2-live-attack.txt 2>&1
$AG watch > $W/w.log 2>&1 & PIDS+=($!); sleep 3
{ echo; echo "### 3. Four attacks at the same time, and a real visitor"
  bot visitor 51.15.1.1
  echo "anna from her own address: $(ssh_try 51.15.1.1 Correct-Horse-9)"
  bot passwords 185.220.101.45 & A=$!; bot flood 45.155.205.33 & C=$!; bot scanner 80.94.95.10 & D=$!
  for n in 1 2; do for i in $(seq 1 10); do ssh_try 45.9.20.$i wrong$n$i >/dev/null; done; sleep 3; done
  wait $A $C $D; sleep 6
  echo "botnet      45.9.20.1-10     10 addresses, 2 guesses each. Next try: $(ssh_try 45.9.20.4 wrong)"
  bot visitor 51.15.1.1
  echo "anna from her own address: $(ssh_try 51.15.1.1 Correct-Horse-9)"
  run $S iptables -S INPUT; echo; echo '$ attackguard bots'; $AG bots
} >> $OUT/2-live-attack.txt 2>&1
T=$(cat $W/dashboard.token 2>/dev/null)
[ -n "${SHOT:-}" ] && $S python3 - "$T" > $W/data.json <<'P' && cp $W/data.json "$SHOT"
import sys, urllib.request
print(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8088/api/data", headers={"Cookie": "ag_session=" + sys.argv[1]})).read().decode())
P
{ echo "### 4. The ban ends by itself, and a repeat offender gets a longer one (first ban set to 1 minute for this test)"
  for i in $(seq 70); do $S iptables -S INPUT | grep -q DROP || break; sleep 1; done; echo "firewall DROP rules after the ban time: $($S iptables -S INPUT | grep -c DROP)"
  bot visitor 185.220.101.45; echo "the bot comes back:"; sleep 1; bot scanner 185.220.101.45; sleep 2
  echo; echo '$ attackguard bots'; $AG bots
  run $AG unblock --all | sed "s#\$ .*attackguard.json#\$ attackguard#"; echo "firewall DROP rules: $($S iptables -S INPUT | grep -c DROP)"
} > $OUT/3-ban-ends.txt 2>&1
cut -c1-260 $W/w.log > $OUT/4-service-log.txt
