#!/bin/bash
# End-to-end with the real AttackGuard Console (Python): enrol the Rust agent over mTLS, check a forged CA
# fingerprint is refused, stop a ransomware simulation and see the alert in the console, then isolate and
# release the machine from the console. The agent runs in its own network namespace.
#   sudo tests/live/console-e2e.sh target/release /path/to/AttackGuard-checkout
B=$(cd "${1:-target/release}" && pwd)
C=$(cd "${2:?give the folder of an AttackGuard checkout that has the console}" && pwd)
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
export ATTACKGUARD_PRO_DATA=/tmp/agp-console
CD=/tmp/cons
rm -rf $ATTACKGUARD_PRO_DATA $CD; mkdir -p $ATTACKGUARD_PRO_DATA /srv/agtest
ip netns del agns 2>/dev/null; ip link del agv0 2>/dev/null
ip netns add agns; ip link add agv0 type veth peer name agv1; ip link set agv1 netns agns
ip addr add 10.77.0.1/24 dev agv0; ip link set agv0 up
ip netns exec agns ip addr add 10.77.0.2/24 dev agv1; ip netns exec agns ip link set agv1 up; ip netns exec agns ip link set lo up
python3 -m http.server 9000 --bind 10.77.0.1 >/dev/null 2>&1 & WEB=$!

echo "== console: init, token, serve"
(cd $C && python3 -m attackguard console init --dir $CD --name 10.77.0.1 --agent-port 18443 --admin-port 18444) | tail -3
python3 -c "import json;p='$CD/console.json';c=json.load(open(p));c['checkin_seconds']=10;json.dump(c,open(p,'w'))"
echo "(check-in interval set to 10s for the test)"
TOKEN=$(cd $C && python3 -m attackguard console token --dir $CD --uses 1 | grep '^AG1\.')
(cd $C && exec python3 -m attackguard console serve --dir $CD > /tmp/console.log 2>&1) & CONS=$!
sleep 2

echo "== agent: licence + enrol"
$B/ag-license issue --key $ROOT/keys/dev-license.key --customer "Console Test" --expires 2027-12-31 --out /tmp/c-lic.json >/dev/null
$B/attackguard-pro license install /tmp/c-lic.json | head -2
ip netns exec agns $B/attackguard-pro enroll "$TOKEN" --name pro-test-pc
echo "== wrong CA fingerprint is refused"
BAD=$(python3 -c "import base64,sys;t=sys.argv[1][4:];r=base64.urlsafe_b64decode(t+'='*(-len(t)%4)).decode().split('|');r[2]='0'*64;print('AG1.'+base64.urlsafe_b64encode('|'.join(r).encode()).decode().rstrip('='))" "$TOKEN")
ATTACKGUARD_PRO_DATA=/tmp/agp-bad ip netns exec agns $B/attackguard-pro enroll "$BAD" || true

echo "== agent: run, ransomware simulation, check-in"
ip netns exec agns $B/attackguard-pro run --protect /srv/agtest --seconds 240 > /tmp/agent-console.log 2>&1 & AG=$!
sleep 4
ip netns exec agns $B/attackguard-pro simulate --dir /srv/agtest/console-sim --files 40 | tail -1
sleep 2
ip netns exec agns $B/attackguard-pro sync
echo "== console database: machine and alerts"
cd $C && python3 - "$CD" <<'PY'
import sys
from attackguard.console import server
c = server.Console(sys.argv[1])
for a in c.db.q("SELECT id, hostname, os, version, isolation FROM agents"):
    print("machine:", dict(a))
for a in c.db.q("SELECT local_id, severity, rule, title FROM alerts WHERE agent_id<>'console' ORDER BY id"):
    print("alert:  ", dict(a))
aid = c.db.q("SELECT id FROM agents")[0]["id"]
c.set_isolation(aid, True, "admin-test")
print("console: isolation requested for", aid)
PY
cd /tmp
sleep 1
ip netns exec agns $B/attackguard-pro sync >/dev/null
sleep 3   # the running agent picks it up on its next check-in (forced via sync's state)
probe() { ip netns exec agns curl -s -o /dev/null -m 3 -w "%{http_code}" http://10.77.0.1:$1/ || true; }
for i in $(seq 1 30); do grep -q "console asked to isolate" /tmp/agent-console.log && break; sleep 2; done
echo "isolation state: $(ip netns exec agns $B/attackguard-pro isolate status | head -1)"
echo "web :9000 from isolated agent -> $(probe 9000) (000 = blocked)"
ip netns exec agns $B/attackguard-pro sync
cd $C && python3 - "$CD" <<'PY'
import sys
from attackguard.console import server
c = server.Console(sys.argv[1])
a = c.db.q("SELECT id, isolation, last_seen FROM agents")[0]
print("console sees:", dict(a))
c.set_isolation(a["id"], False, "admin-test")
PY
cd /tmp
for i in $(seq 1 30); do grep -q "console released isolation" /tmp/agent-console.log && break; sleep 2; done
echo "isolation state: $(ip netns exec agns $B/attackguard-pro isolate status | head -1)"
echo "web :9000 after release -> $(probe 9000)"
sleep 1
echo "== agent log"; cat /tmp/agent-console.log
kill $CONS $WEB $AG 2>/dev/null; sleep 2
ip netns del agns; ip link del agv0 2>/dev/null
