#!/bin/bash
# Evidence: Standard + Pro agents on one machine are shown as one machine (console side).
C=/tmp/ev/c; OUT=/tmp/ev/out/11-editions.txt
pkill -f "attackguard console serve"; sleep 1
(attackguard console serve --dir $C >/tmp/ev/serve.log 2>&1 &); sleep 2
rm -rf /tmp/ev/pro/web /tmp/ev/pro/pc
run() { echo "\$ $*" ; eval "$@" 2>&1; echo; }
show() { echo "\$ $1"; shift; eval "$@" 2>&1; echo; }
{
for m in web fs; do attackguard -c /tmp/ev/$m/attackguard.json agent sync >/dev/null 2>&1; done; ip netns exec office attackguard -c /tmp/ev/pc/attackguard.json agent sync >/dev/null 2>&1
echo "# The console (new build) upgrades its database: two new columns on start-up"
run "python3 -c \"import sqlite3;print([r[1] for r in sqlite3.connect('$C/console.db').execute('pragma table_info(agents)')][-2:])\""
TOK2=$(attackguard console token --dir $C --uses 1 --note 'pro agent 2' | grep -o 'AG1\.[A-Za-z0-9_-]*' | head -1)
TOK=$(attackguard console token --dir $C --uses 2 --note 'pro agents' | grep -o 'AG1\.[A-Za-z0-9_-]*' | head -1)
WEBID=$(python3 -c "import json;print(json.load(open('/tmp/ev/web/console/agent.json'))['agent_id'])")
echo "# web-server-01 already runs the Standard agent (id $WEBID)."
echo "# A Pro agent is added on the same machine; it sends edition=pro and the Standard agent's id from <data>/console/agent.json"
show "attackguard-pro enroll AG1.<token>   (stand-in client, same protocol as the Rust agent)" "env -u HTTPS_PROXY -u https_proxy python3 -I /tmp/ev/pro/fakepro.py $TOK $WEBID web-server-01 /tmp/ev/pro/web"
echo "# A Pro agent on ANOTHER machine (RECEPTION-PC, 10.99.0.2) claims web-server-01's id: the link is refused"
show "ip netns exec office attackguard-pro enroll AG1.<token>" "ip netns exec office env -u HTTPS_PROXY -u https_proxy python3 -I /tmp/ev/pro/fakepro.py $TOK $WEBID RECEPTION-PC /tmp/ev/pro/pc"
run "python3 -c \"import sqlite3;[print(*r,sep=' | ') for r in sqlite3.connect('$C/console.db').execute('select hostname,edition,version,addr,coalesce(linked_to,\\'-\\') from agents where revoked=0 order by hostname,edition')]\""
echo "# Admin revokes that wrongly linked Pro agent (done here in the console database, same effect as the Revoke button);"
echo "# RECEPTION-PC's Pro agent is installed correctly, with RECEPTION-PC's own Standard agent id"
ROGUE=$(python3 -c "import sqlite3;print(sqlite3.connect('$C/console.db').execute(\"select id from agents where edition='pro' and hostname='RECEPTION-PC' and revoked=0\").fetchone()[0])")
python3 -c "import sqlite3;d=sqlite3.connect('$C/console.db');d.execute(\"update agents set revoked=1 where id='$ROGUE'\");d.commit()"
PCID=$(python3 -c "import json;print(json.load(open('/tmp/ev/pc/console/agent.json'))['agent_id'])")
rm -rf /tmp/ev/pro/pc
show "ip netns exec office attackguard-pro enroll AG1.<new token>" "ip netns exec office env -u HTTPS_PROXY -u https_proxy python3 -I /tmp/ev/pro/fakepro.py $TOK2 $PCID RECEPTION-PC /tmp/ev/pro/pc"
run "python3 -c \"import sqlite3;[print(*r,sep=' | ') for r in sqlite3.connect('$C/console.db').execute('select hostname,edition,version,addr,coalesce(linked_to,\\'-\\') from agents where revoked=0 order by hostname,edition')]\""
echo "# The console counts machines, not agents: 3 machines online; each Pro agent is shown as part of its machine"
show "GET /api/overview  -> agents" "python3 -I -c \"import sys;sys.path.insert(0,'/home/user/attackguard');from attackguard.console.server import Console;c=Console('$C');print(c.overview()['agents']);print([(a['hostname'],a['edition'],bool(a['pro']),bool(a['part_of'])) for a in c.agent_rows() if not a['revoked']])\""
} > $OUT 2>&1
cat $OUT
