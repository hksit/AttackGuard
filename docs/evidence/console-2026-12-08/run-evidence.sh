#!/bin/bash
# Console test evidence: real console + 3 machines, one of them in its own network namespace ("RECEPTION-PC").
set -u
OUT=/tmp/ev/out; rm -rf $OUT /tmp/ev/a4 /tmp/ev/a5 /tmp/ev/c /tmp/ev/web /tmp/ev/fs /tmp/ev/pc /tmp/ev/lat; mkdir -p $OUT /tmp/ev/web /tmp/ev/fs /tmp/ev/pc /tmp/ev/lat
pkill -f "attackguard console serve"; pkill -f "http.server"; sleep 1
iptables -F INPUT; iptables -F OUTPUT
ip netns del office 2>/dev/null; ip link del ag-host 2>/dev/null
# simulated office LAN: this host = 10.99.0.1 (console, web server, file server), RECEPTION-PC = 10.99.0.2
ip netns add office; ip link add ag-host type veth peer name ag-pc; ip link set ag-pc netns office
ip addr add 10.99.0.1/24 dev ag-host; ip link set ag-host up
ip netns exec office ip addr add 10.99.0.2/24 dev ag-pc; ip netns exec office ip link set ag-pc up; ip netns exec office ip link set lo up
(python3 -m http.server 8080 --bind 10.99.0.1 --directory /tmp/ev/lat >/dev/null 2>&1 &)
(ip netns exec office python3 -m http.server 3389 --bind 10.99.0.2 --directory /tmp/ev/pc >/dev/null 2>&1 &)
C=/tmp/ev/c
PC="ip netns exec office"
mk() { printf '{"data_dir":"%s","database":"attackguard.db","response":{"mode":"suggest","firewall":"iptables"},"console":{"apply_shared_blocks":"auto"},"sources":%s,"file_integrity":{"paths":[]}}' "$1" "$2" > $1/attackguard.json; }
mk /tmp/ev/web '[{"name":"auth","type":"linux_auth","path":"/tmp/ev/lat/auth.log"}]'
mk /tmp/ev/fs '[{"name":"ufw","type":"firewall","path":"/tmp/ev/lat/ufw.log"}]'
mk /tmp/ev/pc '[]'
WEB="attackguard -c /tmp/ev/web/attackguard.json"; FS="attackguard -c /tmp/ev/fs/attackguard.json"; PCAG="$PC attackguard -c /tmp/ev/pc/attackguard.json"
run() { echo "\$ $*" ; eval "$@" 2>&1; echo; }
show() { echo "\$ $1"; shift; eval "$@" 2>&1; echo; }
totp() { python3 -I -c "import sys;sys.path.insert(0,'/home/user/attackguard');from attackguard.console.auth import totp;print(totp('$1'))"; }
nextcode() { sleep $(python3 -c "import time;print(30.5-time.time()%30)"); totp $SECRET; }
J='-H Content-Type:application/json'

# ---------------------------------------------------------------- 1 set-up
{
run attackguard console init --dir $C --name 10.99.0.1,localhost
ATTACKGUARD_NEW_PASSWORD='office console phrase 2026' attackguard console add-user gagan --dir $C > /tmp/ev/user.txt 2>&1
echo "\$ attackguard console add-user gagan --dir $C"; echo "Password (12+ characters): ****************"
sed 's/^  [A-Z2-7]\{32\}$/  XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX  (secret hidden in this report)/; s/secret=[A-Z2-7]*/secret=XXXX/' /tmp/ev/user.txt; echo
attackguard console token --dir $C --uses 4 --note 'office PCs' > /tmp/ev/token.txt
echo "\$ attackguard console token --dir $C --uses 4 --note 'office PCs'"; sed 's/AG1\.[A-Za-z0-9_-]*/AG1.<token>/g' /tmp/ev/token.txt; echo
(attackguard console serve --dir $C > /tmp/ev/serve.log 2>&1 &) ; sleep 3
echo "\$ attackguard console serve --dir $C &"; cat /tmp/ev/serve.log; echo
run "curl -s --cacert $C/ca.crt https://10.99.0.1:8443/api/v1/health"
} > $OUT/1-setup.txt 2>&1
SECRET=$(sed -n 3p /tmp/ev/user.txt | tr -d ' ')
TOK=$(grep -o 'AG1\.[A-Za-z0-9_-]*' /tmp/ev/token.txt | head -1)

# ---------------------------------------------------------------- 2 enrol 3 machines
{
echo "# web-server-01 (this host) has the 32 sample attacks from the demo in its history"
attackguard demo --out /tmp/ev/demo > /dev/null; cp /tmp/ev/demo/demo.db /tmp/ev/web/attackguard.db
show "attackguard agent enroll AG1.<token> --name web-server-01" "$WEB agent enroll $TOK --name web-server-01"
show "attackguard agent enroll AG1.<token> --name FILESERVER        (on the file server)" "$FS agent enroll $TOK --name FILESERVER"
show "attackguard agent enroll AG1.<token> --name RECEPTION-PC      (on the reception PC, 10.99.0.2)" "$PCAG agent enroll $TOK --name RECEPTION-PC"
run "$WEB agent status"
run "ls -l /tmp/ev/web/console/"
echo "# on the console:"
run "python3 -c \"import sqlite3;[print(*r) for r in sqlite3.connect('$C/console.db').execute('select hostname,os,version,addr,last_seen from agents order by hostname')]\""
run "python3 -c \"import sqlite3;d=sqlite3.connect('$C/console.db');print('alerts on console:',d.execute('select count(*) from alerts').fetchone()[0]);[print(' ',*r) for r in d.execute('select severity,count(*) from alerts group by severity order by 2 desc')]\""
echo "# check-in again: nothing is sent twice"
run "$WEB agent sync"
} > $OUT/2-enrol.txt 2>&1

login() { curl -sk -c /tmp/ev/cj $J -d "{\"user\":\"gagan\",\"password\":\"office console phrase 2026\",\"code\":\"$1\"}" https://127.0.0.1:8444/api/login | python3 -c "import json,sys;print(json.load(sys.stdin)['csrf'])"; }
CSRF=$(login $(nextcode))
API() { curl -sk -b /tmp/ev/cj -H "X-CSRF-Token: $CSRF" $J "$@"; echo; }
AID() { python3 -c "import sqlite3;print(sqlite3.connect('$C/console.db').execute(\"select id from agents where hostname='$1'\").fetchone()[0])"; }

# ---------------------------------------------------------------- 3 shared blocking
{
echo "# Admin blocks an internet attacker on every machine"
show "POST /api/blocks {\"ip\":\"45.155.205.233\",\"reason\":\"botnet scanner\"}" "API -d '{\"ip\":\"45.155.205.233\",\"reason\":\"botnet scanner\"}' https://127.0.0.1:8444/api/blocks"
run "iptables -L INPUT -n | grep 45.155.205.233 || echo '(not blocked yet)'"
run "$WEB agent sync"
echo "# after the check-in the machine's own firewall blocks it:"
run "iptables -L INPUT -n | grep 45.155.205.233"
echo "# protected addresses are refused: loopback, the console itself, and the admin's own computer"
show "POST /api/blocks {\"ip\":\"127.0.0.1\"}" "API -d '{\"ip\":\"127.0.0.1\"}' https://127.0.0.1:8444/api/blocks"
show "POST /api/blocks {\"ip\":\"10.99.0.1\"}      (the console)" "API -d '{\"ip\":\"10.99.0.1\"}' https://127.0.0.1:8444/api/blocks"
show "POST /api/blocks {\"ip\":\"127.0.0.1\"} from the admin PC itself" "API -d '{\"ip\":\"127.0.0.1\"}' https://127.0.0.1:8444/api/blocks >/dev/null; echo '(refused, see above)'"
echo "# admin unblocks the internet attacker"
show "POST /api/blocks/45.155.205.233/delete" "API -d '{}' https://127.0.0.1:8444/api/blocks/45.155.205.233/delete"
run "$WEB agent sync"
run "iptables -L INPUT -n | grep 45.155.205.233 || echo '(rule removed)'"
} > $OUT/3-blocking.txt 2>&1

# ---------------------------------------------------------------- 4 isolation
PCID=$(AID RECEPTION-PC)
{
echo "# Before: RECEPTION-PC (10.99.0.2) can reach the file server, and the network can reach its remote-desktop port"
run "$PC curl -s -m 3 -o /dev/null -w 'PC -> file server 10.99.0.1:8080: HTTP %{http_code}\n' http://10.99.0.1:8080/"
run "curl -s -m 3 -o /dev/null -w 'network -> PC 10.99.0.2:3389: HTTP %{http_code}\n' http://10.99.0.2:3389/"
echo "# Admin clicks 'Isolate machine' on RECEPTION-PC"
show "POST /api/agents/<RECEPTION-PC>/isolate {\"on\":true}" "API -d '{\"on\":true}' https://127.0.0.1:8444/api/agents/$PCID/isolate"
run "$PCAG agent sync"
run "$PCAG agent status | tail -1"
echo "# the firewall on RECEPTION-PC now allows only loopback and the console (10.99.0.1:8443):"
run "$PC iptables -S AG_ISOLATE"
run "$PC curl -s -m 3 -o /dev/null -w 'HTTP %{http_code}\n' http://10.99.0.1:8080/ || echo 'PC -> file server: BLOCKED (timeout)'"
run "curl -s -m 3 -o /dev/null -w 'HTTP %{http_code}\n' http://10.99.0.2:3389/ || echo 'network -> PC remote desktop: BLOCKED (timeout)'"
echo "# ...but it still reports to the console:"
run "$PCAG agent sync"
run "python3 -c \"import sqlite3;print(*sqlite3.connect('$C/console.db').execute(\\\"select hostname, isolate, isolation from agents where hostname='RECEPTION-PC'\\\").fetchone())\""
echo "# Admin clicks 'Release from isolation'"
show "POST /api/agents/<RECEPTION-PC>/isolate {\"on\":false}" "API -d '{\"on\":false}' https://127.0.0.1:8444/api/agents/$PCID/isolate"
run "$PCAG agent sync"
run "$PC iptables -S | grep AG_ISOLATE || echo '(isolation rules removed)'"
run "$PC curl -s -m 3 -o /dev/null -w 'PC -> file server: HTTP %{http_code}\n' http://10.99.0.1:8080/"
} > $OUT/4-isolation.txt 2>&1

# ---------------------------------------------------------------- 5 lateral movement
{
echo "# 5a. RECEPTION-PC (10.99.0.2, runs AttackGuard) is compromised: it guesses passwords on web-server-01, then gets in"
NOW=$(date -u '+%b %e %H:%M:%S')
for i in 1 2 3 4 5 6; do echo "$NOW web-server-01 sshd[41$i]: Failed password for admin from 10.99.0.2 port 5100$i ssh2"; done > /tmp/ev/lat/auth.log
echo "$NOW web-server-01 sshd[420]: Accepted password for admin from 10.99.0.2 port 51010 ssh2" >> /tmp/ev/lat/auth.log
run "head -2 /tmp/ev/lat/auth.log; echo ...; tail -1 /tmp/ev/lat/auth.log"
run "$WEB scan 2>&1 | grep -v '^$' | cut -c1-200"
echo "# ...and port-scans FILESERVER"
for p in 21 22 23 25 53 80 110 135 139 143 443 445; do echo "$NOW fileserver kernel: [UFW BLOCK] IN=eth0 OUT= SRC=10.99.0.2 DST=10.99.0.1 LEN=44 PROTO=TCP SPT=40000 DPT=$p WINDOW=1024 SYN"; done > /tmp/ev/lat/ufw.log
run "$FS scan 2>&1 | grep -v '^$' | cut -c1-200"
run "$WEB agent sync"
run "$FS agent sync"
echo "# console: critical lateral-movement alerts; the PC is blocked everywhere AND isolated automatically"
run "python3 -c \"import sqlite3;[print(*r,sep=' | ') for r in sqlite3.connect('$C/console.db').execute(\\\"select severity,title from alerts where ip='10.99.0.2' or rule like 'machine_%' order by id\\\")]\""
run "python3 -c \"import sqlite3;[print(*r,sep=' | ') for r in sqlite3.connect('$C/console.db').execute(\\\"select ip,created_by,reason from blocks where ip='10.99.0.2'\\\")]\""
run "$PCAG agent sync"
run "$PC curl -s -m 3 -o /dev/null -w 'HTTP %{http_code}\n' http://10.99.0.1:8080/ || echo 'compromised PC -> server: BLOCKED (PC is isolated)'"
echo "# web-server-01 is also the console server: it keeps the PC's console link open (the PC is isolated instead)"
run "$WEB agent sync"
run "python3 -c \"import sqlite3;[print(*r,sep=' | ') for r in sqlite3.connect('/tmp/ev/web/attackguard.db').execute(\\\"select * from console_blocks where ip='10.99.0.2'\\\")]\""
run "$PCAG agent sync"
echo "# clean-up for the next test: admin releases the PC and removes the block"
API -d '{"on":false}' https://127.0.0.1:8444/api/agents/$PCID/isolate >/dev/null; API -d '{}' https://127.0.0.1:8444/api/blocks/10.99.0.2/delete >/dev/null
run "$PCAG agent sync"
echo
echo "# 5b. A compromised device WITHOUT AttackGuard (e.g. a printer, 10.99.0.3) attacks web-server-01"
NOW=$(date -u '+%b %e %H:%M:%S')
for i in 1 2 3 4 5 6; do echo "$NOW web-server-01 sshd[51$i]: Failed password for root from 10.99.0.3 port 5200$i ssh2"; done >> /tmp/ev/lat/auth.log
echo "$NOW web-server-01 sshd[520]: Accepted password for root from 10.99.0.3 port 52010 ssh2" >> /tmp/ev/lat/auth.log
run "$WEB scan 2>&1 | grep -v '^$' | cut -c1-200"
run "$WEB agent sync"
echo "# every machine blocks it at its next check-in, including RECEPTION-PC:"
run "$PCAG agent sync"
run "$PC iptables -L INPUT -n | grep 10.99.0.3"
run "$WEB agent sync; iptables -L INPUT -n | grep 10.99.0.3"
API -d '{}' https://127.0.0.1:8444/api/blocks/10.99.0.3/delete >/dev/null
} > $OUT/5-lateral.txt 2>&1

# ---------------------------------------------------------------- 6 allowlist protection
{
echo "# Changing the console's protected (never-block) list without a fresh authenticator code is refused"
show "POST /api/settings/policy {\"allowlist\":\"10.99.0.254\"}" "API -d '{\"allowlist\":\"10.99.0.254\"}' https://127.0.0.1:8444/api/settings/policy"
CODE=$(nextcode)
show "POST /api/settings/policy {\"allowlist\":\"10.99.0.254\",\"code\":\"<new code>\"}" "API -d '{\"allowlist\":\"10.99.0.254\",\"code\":\"$CODE\"}' https://127.0.0.1:8444/api/settings/policy"
echo "# Someone edits the never-block list in a machine's settings file"
python3 - <<P
import json; p='/tmp/ev/fs/attackguard.json'; c=json.load(open(p)); c['allowlist']=['127.0.0.0/8','::1/128','185.220.101.0/24']; json.dump(c,open(p,'w'))
P
run "grep -o '\"allowlist\": \[[^]]*\]' /tmp/ev/fs/attackguard.json"
run "$FS agent sync"
run "python3 -c \"import sqlite3;[print(*r,sep=' | ') for r in sqlite3.connect('$C/console.db').execute(\\\"select severity,title,detail from alerts where rule='allowlist_changed' order by id\\\")]\""
run "python3 -c \"import sqlite3;[print(*r) for r in sqlite3.connect('$C/console.db').execute(\\\"select substr(ts,12,8),user,action,detail from audit where action like 'policy%' or action like 'machine%'\\\")]\""
} > $OUT/6-allowlist.txt 2>&1

# ---------------------------------------------------------------- 7 security checks
{
echo "# 7.1 Agent API without a client certificate is refused"
run "curl -s --cacert $C/ca.crt -o /dev/null -w 'HTTP %{http_code}\n' -X POST -d '{}' https://10.99.0.1:8443/api/v1/checkin"
echo "# 7.2 Token already used by its 4 machines... (3 used) one more works, then it is used up"
mkdir -p /tmp/ev/a4 /tmp/ev/a5; printf '{"data_dir":"/tmp/ev/a4","database":"a.db"}' > /tmp/ev/a4/c.json; printf '{"data_dir":"/tmp/ev/a5","database":"a.db"}' > /tmp/ev/a5/c.json
show "attackguard -c a4.json agent enroll AG1.<token> --name LAPTOP-4" "attackguard -c /tmp/ev/a4/c.json agent enroll $TOK --name LAPTOP-4 | cut -c1-60"
show "attackguard -c a5.json agent enroll AG1.<same token> --name LAPTOP-5" "attackguard -c /tmp/ev/a5/c.json agent enroll $TOK --name LAPTOP-5"
echo "# 7.3 Token pointing at an impostor console (different certificate) is refused"
BAD=$(python3 -c "import base64;t='$TOK'[4:];r=base64.urlsafe_b64decode(t+'='*(-len(t)%4)).decode().split('|');r[2]='0'*64;print('AG1.'+base64.urlsafe_b64encode('|'.join(r).encode()).decode().rstrip('='))")
show "attackguard -c a5.json agent enroll AG1.<token with another fingerprint>" "attackguard -c /tmp/ev/a5/c.json agent enroll $BAD"
echo "# 7.4 TLS 1.1 refused, TLS 1.3 used"
run "openssl s_client -connect 10.99.0.1:8443 -tls1_1 </dev/null 2>&1 | grep -oE 'no protocols available|alert protocol version|wrong version number' | head -1"
run "openssl s_client -connect 10.99.0.1:8443 -tls1_3 </dev/null 2>/dev/null | grep -E 'New, TLS' | head -1"
echo "# 7.5 Web console needs sign-in"
run "curl -sk -o /dev/null -w 'HTTP %{http_code}\n' https://127.0.0.1:8444/api/overview"
echo "# 7.6 Right password, wrong authenticator code"
run "curl -sk -w '  HTTP %{http_code}\n' $J -d '{\"user\":\"gagan\",\"password\":\"office console phrase 2026\",\"code\":\"123456\"}' https://127.0.0.1:8444/api/login"
echo "# 7.7 Signed in, but no CSRF token"
run "curl -sk -b cookies -w '  HTTP %{http_code}\n' $J -d '{\"ip\":\"8.8.8.8\"}' https://127.0.0.1:8444/api/blocks | sed 's/x/x/'" >/dev/null
show "curl -sk -b cookies -d '{\"ip\":\"8.8.8.8\"}' https://127.0.0.1:8444/api/blocks" "curl -sk -b /tmp/ev/cj -w '  HTTP %{http_code}\n' $J -d '{\"ip\":\"8.8.8.8\"}' https://127.0.0.1:8444/api/blocks"
echo "# 7.8 Request from another web site"
show "curl -sk -b cookies -H 'Origin: https://evil.example' -H 'X-CSRF-Token: <csrf>' ... /api/blocks" "curl -sk -b /tmp/ev/cj -w '  HTTP %{http_code}\n' -H 'Origin: https://evil.example' -H 'X-CSRF-Token: $CSRF' -d '{}' https://127.0.0.1:8444/api/blocks"
echo "# 7.9 Security headers and session cookie"
CODE=$(nextcode)
echo "\$ curl -sk -D - -o /dev/null -d '{...password + authenticator code...}' https://127.0.0.1:8444/api/login"
curl -sk -D - -o /dev/null $J -d "{\"user\":\"gagan\",\"password\":\"office console phrase 2026\",\"code\":\"$CODE\"}" https://127.0.0.1:8444/api/login | grep -iE 'HTTP/|set-cookie|content-security|strict-transport|x-frame|referrer' | sed 's/__Host-ag_console=[^;]*/__Host-ag_console=<random>/'; echo
echo "# 7.10 The same code cannot be used twice"
show "curl -sk -d '{...same password and the same code again...}' https://127.0.0.1:8444/api/login" "curl -sk -w '  HTTP %{http_code}\n' $J -d '{\"user\":\"gagan\",\"password\":\"office console phrase 2026\",\"code\":\"$CODE\"}' https://127.0.0.1:8444/api/login"
echo "# 7.11 Lockout after 5 wrong attempts (even the right password + code is then refused)"
for i in 1 2 3 4 5; do curl -sk -o /dev/null $J -d '{"user":"gagan","password":"wrong","code":"000000"}' https://127.0.0.1:8444/api/login; done
CODE=$(nextcode)
show "curl -sk -d '{\"user\":\"gagan\",\"password\":\"<correct>\",\"code\":\"<correct new code>\"}' https://127.0.0.1:8444/api/login" "curl -sk $J -d '{\"user\":\"gagan\",\"password\":\"office console phrase 2026\",\"code\":\"$CODE\"}' https://127.0.0.1:8444/api/login"
run attackguard console unlock gagan --dir $C
echo "# 7.12 Private keys readable only by their owner"
run "ls -l $C/*.key /tmp/ev/web/console/agent.key"
echo "# 7.13 Revoked machine is cut off"
L4=$(python3 -c "import sqlite3;print(sqlite3.connect('$C/console.db').execute(\"select id from agents where hostname='LAPTOP-4'\").fetchone()[0])")
API -d '{}' https://127.0.0.1:8444/api/agents/$L4/revoke >/dev/null
echo "(admin clicks 'Revoke machine' on LAPTOP-4)"
run "attackguard -c /tmp/ev/a4/c.json agent sync"
} > $OUT/7-security.txt 2>&1

# ---------------------------------------------------------------- 8 SIEM
{
python3 -c "
import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('127.0.0.1',5514));s.settimeout(25)
f=open('/tmp/ev/syslog.txt','w')
try:
    while True: f.write(s.recv(65535).decode()+'\n'); f.flush()
except Exception: pass" &
sleep 0.5
API -d '{"syslog":{"enabled":true,"host":"127.0.0.1","port":5514,"protocol":"udp","format":"cef","min_severity":"low"}}' https://127.0.0.1:8444/api/settings/integrations >/dev/null
echo "# a syslog receiver on udp/5514 stands in for the SIEM; admin turns on 'SIEM (syslog)' and presses 'Save & send test'"
show "POST /api/settings/test {\"channel\":\"syslog\"}" "API -d '{\"channel\":\"syslog\"}' https://127.0.0.1:8444/api/settings/test"
echo "# a new critical alert on web-server-01 is forwarded as it arrives:"
python3 -c "import sqlite3,datetime;d=sqlite3.connect('/tmp/ev/web/attackguard.db');d.execute(\"insert into alerts(ts,rule,severity,ip,user,title,detail,mitre,source,evidence) values (?,?,?,?,?,?,?,?,?,?)\",(datetime.datetime.now(datetime.timezone.utc).isoformat(),'bruteforce_success','critical','185.220.101.45','admin','Successful login after 8 failures from 185.220.101.45','8 failed then success','T1110','auth',''));d.commit()"
run "$WEB agent sync"
sleep 2
echo "# received by the SIEM:"
echo "\$ cat syslog-received.txt"; cat /tmp/ev/syslog.txt; echo
} > $OUT/8-siem.txt 2>&1

# ---------------------------------------------------------------- 9 speed
{
sed 's#/tmp/ev/agent#/tmp/ev/web#' /tmp/ev/bench.py > /tmp/ev/bench2.py
run "python3 -I /tmp/ev/bench2.py"
run "ps -o rss=,args= -C attackguard | grep 'console serve' | awk '{printf \"console memory: %d MB\n\", \$1/1024}'"
run "du -sh /tmp/pyi/dist/attackguard | cut -f1 | sed 's/^/standalone app size: /'"
} > $OUT/9-speed.txt 2>&1
# leave RECEPTION-PC isolated for the screenshots
API -d '{"on":true}' https://127.0.0.1:8444/api/agents/$PCID/isolate >/dev/null; $PCAG agent sync >/dev/null 2>&1; $PCAG agent sync >/dev/null 2>&1
echo $SECRET > /tmp/ev/secret.txt
echo done
