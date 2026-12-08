#!/bin/bash
# Isolation test inside a separate network namespace, so the test machine's own network is not touched.
# Host side 10.77.0.1 runs a fake console on :8443 and another web service on :9000.
#   sudo tests/live/isolation-netns.sh target/release
set -u
BIN=$(cd "${1:-target/release}" && pwd)
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
export ATTACKGUARD_PRO_DATA=$(mktemp -d /tmp/agp-iso.XXXX)
"$BIN/ag-license" issue --key "$ROOT/keys/dev-license.key" --customer "Isolation Test" --expires 2030-12-31 --out "$ATTACKGUARD_PRO_DATA/l.json" >/dev/null
"$BIN/attackguard-pro" license install "$ATTACKGUARD_PRO_DATA/l.json" >/dev/null
ip netns del agns 2>/dev/null; ip link del agv0 2>/dev/null
ip netns add agns
ip link add agv0 type veth peer name agv1
ip link set agv1 netns agns
ip addr add 10.77.0.1/24 dev agv0; ip link set agv0 up
ip netns exec agns ip addr add 10.77.0.2/24 dev agv1
ip netns exec agns ip link set agv1 up; ip netns exec agns ip link set lo up
python3 -m http.server 8443 --bind 10.77.0.1 >/dev/null 2>&1 & S1=$!
python3 -m http.server 9000 --bind 10.77.0.1 >/dev/null 2>&1 & S2=$!
sleep 1
probe() { ip netns exec agns curl -s -o /dev/null -m 3 -w "%{http_code}" "http://10.77.0.1:$1/" || true; }
FAIL=0
echo "== before isolation"
B1=$(probe 8443); B2=$(probe 9000); echo "console :8443 -> $B1   other :9000 -> $B2"
echo "== attackguard-pro isolate on --console-ip 10.77.0.1 --port 8443"
ip netns exec agns "$BIN/attackguard-pro" isolate on --console-ip 10.77.0.1 --port 8443
ip netns exec agns nft list table inet attackguard_isolate 2>/dev/null || ip netns exec agns iptables -S
I1=$(probe 8443); I2=$(probe 9000); echo "console :8443 -> $I1   other :9000 -> $I2   (000 = blocked)"
echo "== attackguard-pro isolate off (needs the password once one is set)"
ip netns exec agns "$BIN/attackguard-pro" protect set-password "correct horse battery" >/dev/null
ip netns exec agns "$BIN/attackguard-pro" isolate off && FAIL=1
ip netns exec agns "$BIN/attackguard-pro" isolate off --password "correct horse battery"
A1=$(probe 8443); A2=$(probe 9000); echo "console :8443 -> $A1   other :9000 -> $A2"
kill $S1 $S2; ip netns del agns; ip link del agv0 2>/dev/null
[ "$B1$B2" = 200200 ] && [ "$I1$I2" = 200000 ] && [ "$A1$A2" = 200200 ] || FAIL=1
if [ $FAIL -eq 0 ]; then echo "PASS: isolation keeps only the console reachable, and release restores the network"; else echo "FAIL: isolation"; fi
exit $FAIL
