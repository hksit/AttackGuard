#!/bin/bash
# Live test of a built attackguard-pro on Linux or macOS. Run as root:
#   sudo tests/live/unix.sh target/release
# 1. no licence: ransomware simulation is detected but NOT stopped
# 2. Pro licence: simulation is stopped; backup-wipe command, decoy file and agent-file tamper are killed
# 3. alerts are stored encrypted and the journal verifies
set -u
BIN=$(cd "${1:-target/release}" && pwd)
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
export ATTACKGUARD_PRO_DATA=$(mktemp -d /tmp/agp-live.XXXX)
PROT=$(mktemp -d /tmp/agp-protected.XXXX)
FAIL=0
step() { echo; echo "=== $*"; }
check() { if eval "$2"; then echo "PASS: $1"; else echo "FAIL: $1"; FAIL=1; fi; }
start_agent() {
  "$BIN/attackguard-pro" run --protect "$PROT" --seconds "$1" > "$ATTACKGUARD_PRO_DATA/agent-$2.log" 2>&1 & AGENT=$!
  sleep 6
  grep sensor "$ATTACKGUARD_PRO_DATA/agent-$2.log"
}
stop_agent() { kill "$AGENT" 2>/dev/null; wait "$AGENT" 2>/dev/null; }

step "version and licence (none installed)"
"$BIN/attackguard-pro" --version
"$BIN/attackguard-pro" license show

step "1. free tier: simulation is detected, not stopped"
start_agent 40 free
"$BIN/attackguard-pro" simulate --dir "$PROT/free-sim" --files 40 --rate 20 > "$ATTACKGUARD_PRO_DATA/sim-free.txt"; R=$?
cat "$ATTACKGUARD_PRO_DATA/sim-free.txt"
sleep 2; stop_agent
grep ALERT "$ATTACKGUARD_PRO_DATA/agent-free.log"
check "free tier does not kill" "[ $R -eq 2 ]"
check "free tier still alerts" "grep -q 'Ransomware behaviour detected' $ATTACKGUARD_PRO_DATA/agent-free.log"

step "2. install a Pro licence (issued with the development key)"
"$BIN/ag-license" issue --key "$ROOT/keys/dev-license.key" --customer "CI Test Pty Ltd" --machines 3 --expires 2030-12-31 --out "$ATTACKGUARD_PRO_DATA/ci-licence.json"
"$BIN/attackguard-pro" license install "$ATTACKGUARD_PRO_DATA/ci-licence.json"

step "2a. Pro: ransomware simulation is stopped"
start_agent 60 pro
"$BIN/attackguard-pro" simulate --dir "$PROT/pro-sim" --files 60 --rate 20; R=$?
check "encryptor killed" "[ $R -eq 0 ]"

step "2b. Pro: backup-destruction command is killed"
V=vss; V="${V}admin"
sh -c "sleep 30; true # $V delete shadows /all /quiet" & P=$!
sleep 6; kill -0 $P 2>/dev/null && { echo "still running"; kill $P; }
wait $P 2>/dev/null; RC=$?
check "backup-wipe process killed" "[ $RC -eq 137 ] || [ $RC -eq 9 ]"

step "2c. Pro: changing a decoy file is treated as ransomware"
DECOY=$(ls "$PROT"/'!AttackGuard-decoy'* | head -1)
echo "decoy: $DECOY"
sh -c "echo encrypted >> '$DECOY'; sleep 30" & P=$!
sleep 6; kill -0 $P 2>/dev/null && { echo "still running"; kill $P; }
wait $P 2>/dev/null; RC=$?
check "decoy writer killed" "[ $RC -eq 137 ] || [ $RC -eq 9 ]"

step "2d. Pro: tampering with the agent's settings is stopped"
sh -c "echo '{}' > '$ATTACKGUARD_PRO_DATA/config.json'; sleep 30" & P=$!
sleep 6; kill -0 $P 2>/dev/null && { echo "still running"; kill $P; }
wait $P 2>/dev/null; RC=$?
check "tampering process killed" "[ $RC -eq 137 ] || [ $RC -eq 9 ]"
sleep 2; stop_agent
grep ALERT "$ATTACKGUARD_PRO_DATA/agent-pro.log"
echo "-- agent messages other than alerts:"; grep -v ALERT "$ATTACKGUARD_PRO_DATA/agent-pro.log" | grep -v "^\[fs_usage raw\]" | head -15

step "3. encrypted journal"
"$BIN/attackguard-pro" alerts -n 10
"$BIN/attackguard-pro" verify-journal; check "journal verifies" "[ $? -eq 0 ]"
check "journal holds no plain text" "! grep -q 'Ransomware' $ATTACKGUARD_PRO_DATA/journal/alerts.agj"
"$BIN/attackguard-pro" status | head -40

step "4. tamper protection: password and file lock"
"$BIN/attackguard-pro" protect set-password "correct horse battery"
"$BIN/attackguard-pro" protect lock
if echo x >> "$ATTACKGUARD_PRO_DATA/license.json" 2>/dev/null; then echo "write allowed"; L=1; else echo "write refused"; L=0; fi
check "locked licence file cannot be changed, even by root" "[ $L -eq 0 ]"
"$BIN/attackguard-pro" protect unlock --password "wrong password 1"; check "wrong password refused" "[ $? -ne 0 ]"
"$BIN/attackguard-pro" protect unlock --password "correct horse battery" --minutes 1

simulate_cleanup() { rm -rf "$PROT"; }
simulate_cleanup
echo
if [ $FAIL -eq 0 ]; then echo "ALL LIVE TESTS PASSED"; else echo "SOME LIVE TESTS FAILED"; fi
exit $FAIL
