"""Small local web dashboard (no external libraries). Binds to 127.0.0.1 by default."""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


def get_token(data_dir):
    """Dashboard access token, created on first use, readable only by admins/root."""
    path = os.path.join(data_dir, "dashboard.token")
    if not os.path.exists(path):
        os.makedirs(data_dir, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(32))
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


LOGIN_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>AttackGuard</title>
<style>body{font:15px system-ui,sans-serif;background:#0f1419;color:#e6edf3;display:grid;place-items:center;height:100vh;margin:0}
div{max-width:520px;background:#182029;border:1px solid #26313d;border-radius:8px;padding:24px}code{background:#26313d;padding:2px 6px;border-radius:4px}</style>
</head><body><div><h2>AttackGuard dashboard is locked</h2><p>Open it with an administrator command so only admins can see it:</p>
<p>Windows: Start menu &gt; <b>AttackGuard Dashboard</b><br>Linux / macOS: <code>sudo attackguard open</code></p></div></body></html>"""

PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AttackGuard</title>
<style>
:root{--bg:#0f1419;--card:#182029;--line:#26313d;--text:#e6edf3;--mute:#8b98a5;
--low:#4aa3df;--medium:#e3b341;--high:#f0883e;--critical:#f85149}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;align-items:center;gap:12px;padding:14px 22px;border-bottom:1px solid var(--line)}
header h1{font-size:18px;margin:0}header .s{color:var(--mute);margin-left:auto;font-size:12px}
main{padding:18px 22px;display:grid;gap:16px}
.kpis{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px}
.k{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.k b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.k span{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.k.critical{border-left:4px solid var(--critical)}.k.high{border-left:4px solid var(--high)}.k.medium{border-left:4px solid var(--medium)}.k.low{border-left:4px solid var(--low)}
.row{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;overflow:auto}
.card h2{font-size:13px;margin:0 0 8px;color:var(--mute);text-transform:uppercase;letter-spacing:.04em}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mute);font-weight:500;font-size:12px}td.n{font-variant-numeric:tabular-nums;text-align:right}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;color:#0f1419}
.sev.low{background:var(--low)}.sev.medium{background:var(--medium)}.sev.high{background:var(--high)}.sev.critical{background:var(--critical);color:#fff}
.det{color:var(--mute);font-size:12px}.bar{height:8px;background:var(--high);border-radius:4px}
tr.done{opacity:.45}button{background:#26313d;color:var(--text);border:1px solid #34414f;border-radius:5px;padding:2px 8px;cursor:pointer;font-size:12px}
select,input{background:#0f1419;color:var(--text);border:1px solid var(--line);border-radius:5px;padding:4px 8px}
.tools{display:flex;gap:8px;margin-bottom:8px}
@media(max-width:900px){.kpis{grid-template-columns:repeat(2,1fr)}.row{grid-template-columns:1fr}}
</style></head><body>
<header><h1>AttackGuard</h1><span class="det">attack detection for your own systems</span><span class="s" id="upd"></span></header>
<main>
<section class="kpis" id="kpis"></section>
<section class="row">
 <div class="card"><h2>Top attacking IPs</h2><table id="ips"></table></div>
 <div class="card"><h2>Attack types</h2><table id="rules"></table></div>
</section>
<section class="card"><h2>Bot defence</h2><div id="bots"></div></section>
<section class="card"><h2>Alerts</h2>
 <div class="tools"><select id="fsev"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select>
 <input id="fq" placeholder="Filter by IP, user or text"><label class="det"><input type="checkbox" id="fdone"> show resolved</label></div>
 <table id="alerts"></table></section>
<section class="card"><h2>ASD Essential Eight (this computer) <a class="det" href="hardening" target="_blank">full report</a></h2><div id="e8" class="det">No hardening scan yet. Run: attackguard harden</div></section>
<section class="card"><h2>Blocked / suggested blocks</h2><table id="blocks"></table></section>
</main>
<script>
const $=s=>document.querySelector(s);
function el(tag,attrs,...kids){const e=document.createElement(tag);for(const k in attrs||{}){if(k==='class')e.className=attrs[k];else if(k.startsWith('on'))e[k]=attrs[k];else e.setAttribute(k,attrs[k]);}
 for(const c of kids){e.append(c instanceof Node?c:document.createTextNode(c??''));}return e;}
let DATA={alerts:[],blocks:[]};
async function load(){const r=await fetch('api/data');DATA=await r.json();render();$('#upd').textContent='Updated '+new Date().toLocaleTimeString();
 const h=await fetch('api/hardening');if(h.ok){const H=await h.json();if(H.maturity){const t=el('table',{},el('tr',{},el('th',{},'Strategy'),el('th',{},'Maturity'),el('th',{},'Fail'),el('th',{},'Warn'),el('th',{},'To confirm')));
 for(const k in H.maturity){const m=H.maturity[k];t.append(el('tr',{},el('td',{},m.name),el('td',{},(m.level===null?'n/a':'ML'+m.level)+(m.unverified_above?' *':'')),el('td',{class:'n'},String(m.fail)),el('td',{class:'n'},String(m.warn)),el('td',{class:'n'},String(m.manual))));}
 $('#e8').replaceChildren(el('div',{class:'det'},'Last scan '+H.generated+' ('+H.role+')'),t);}}}
function render(){
 const A=DATA.alerts.filter(a=>a.status!=='resolved');const c={critical:0,high:0,medium:0,low:0};A.forEach(a=>c[a.severity]++);
 $('#kpis').replaceChildren(...['critical','high','medium','low'].map(s=>el('div',{class:'k '+s},el('b',{},String(c[s])),el('span',{},s))),
   el('div',{class:'k'},el('b',{},String(new Set(A.map(a=>a.ip).filter(Boolean)).size)),el('span',{},'attacker IPs')));
 const byIp={};A.forEach(a=>{if(a.ip)byIp[a.ip]=(byIp[a.ip]||0)+1});const top=Object.entries(byIp).sort((a,b)=>b[1]-a[1]).slice(0,8);const mx=top[0]?top[0][1]:1;
 $('#ips').replaceChildren(el('tr',{},el('th',{},'IP'),el('th',{},''),el('th',{},'Alerts')),...top.map(([ip,n])=>el('tr',{},el('td',{},ip),
   el('td',{style:'width:50%'},el('div',{class:'bar',style:'width:'+(100*n/mx)+'%'})),el('td',{class:'n'},String(n)))));
 const byR={};A.forEach(a=>byR[a.rule]=(byR[a.rule]||0)+1);
 $('#rules').replaceChildren(el('tr',{},el('th',{},'Rule'),el('th',{},'Alerts')),...Object.entries(byR).sort((a,b)=>b[1]-a[1]).map(([r,n])=>el('tr',{},el('td',{},r.replaceAll('_',' ')),el('td',{class:'n'},String(n)))));
 const fs=$('#fsev').value,q=$('#fq').value.toLowerCase(),sd=$('#fdone').checked;
 const rows=DATA.alerts.filter(a=>(!fs||a.severity===fs)&&(sd||a.status!=='resolved')&&(!q||JSON.stringify(a).toLowerCase().includes(q))).slice(0,300);
 $('#alerts').replaceChildren(el('tr',{},...['Time (UTC)','Severity','Alert','IP','User','MITRE',''].map(h=>el('th',{},h))),
  ...rows.map(a=>el('tr',{class:a.status==='resolved'?'done':''},el('td',{},a.ts.slice(0,19).replace('T',' ')),el('td',{},el('span',{class:'sev '+a.severity},a.severity)),
   el('td',{},a.title,el('div',{class:'det'},a.detail),el('div',{class:'det',title:a.evidence},(a.evidence||'').slice(0,160))),el('td',{},a.ip||''),el('td',{},a.user||''),el('td',{class:'det'},a.mitre||''),
   el('td',{},a.status==='resolved'?'':el('button',{onclick:()=>resolve(a.id)},'Resolve')))));
 const B=DATA.bots||{mode:'off',bans:[],week:{}},on=B.bans.filter(b=>b.active),T={auto:'Automatic: bots are banned for a limited time',suggest:'Suggest only: bots are reported, nothing is blocked. Turn on with: attackguard bots auto',off:'Off. Turn on with: attackguard bots auto'};
 const wk=Object.entries(B.week).map(([r,n])=>r.slice(4).replaceAll('_',' ')+' '+n).join(', ');
 const left=x=>{const m=Math.max(0,Math.round((new Date(x)-Date.now())/6e4));return m<120?m+' min':m<2880?Math.round(m/60)+' h':Math.round(m/1440)+' days'};
 $('#bots').replaceChildren(el('div',{},el('b',{},T[B.mode]||B.mode)),el('div',{class:'det'},'Last 7 days: '+(wk||'no bot attacks')+'. Banned now: '+on.length+'.'),
  ...(on.length?[el('table',{},el('tr',{},...['Banned address','Why','Offence','Ends in'].map(h=>el('th',{},h))),...on.slice(0,50).map(b=>el('tr',{},el('td',{},b.ip),el('td',{},b.rule.replaceAll('_',' ')),el('td',{},String(b.strikes)),el('td',{},left(b.expires)))))]:[]));
 $('#blocks').replaceChildren(el('tr',{},el('th',{},'IP'),el('th',{},'When'),el('th',{},'Reason'),el('th',{},'State')),
  ...DATA.blocks.map(b=>el('tr',{},el('td',{},b.ip),el('td',{},b.ts.slice(0,19).replace('T',' ')),el('td',{},b.reason),el('td',{},b.applied?'blocked':'suggested (see blocklist file)'))));
}
async function resolve(id){await fetch('api/alerts/'+id+'/resolve',{method:'POST',headers:{'X-AttackGuard':'1'}});load();}
['#fsev','#fq','#fdone'].forEach(s=>$(s).addEventListener('input',render));
load();setInterval(load,15000);
</script></body></html>"""


def serve(store, host="127.0.0.1", port=8088, background=False, open_browser=False, token=None, data_dir=None):
    class H(BaseHTTPRequestHandler):
        def _authed(self):
            if not token:
                return True
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "ag_session" and hmac.compare_digest(v, token):
                    return True
            return False

        def _send(self, code, body, ctype):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if token and q.get("token") and hmac.compare_digest(q["token"][0], token):
                self.send_response(303)
                self.send_header("Set-Cookie", f"ag_session={token}; HttpOnly; SameSite=Strict; Path=/")
                self.send_header("Location", "/")
                self.end_headers()
                return
            if not self._authed():
                self._send(401, LOGIN_PAGE, "text/html; charset=utf-8")
                return
            hard = os.path.join(data_dir or ".", "hardening-latest.json")
            if u.path in ("/", "/index.html"):
                self._send(200, PAGE, "text/html; charset=utf-8")
            elif u.path == "/api/data":
                self._send(200, store.stats_json(), "application/json")
            elif u.path == "/api/hardening":
                if os.path.exists(hard):
                    with open(hard, encoding="utf-8") as f:
                        self._send(200, f.read(), "application/json")
                else:
                    self._send(404, "{}", "application/json")
            elif u.path == "/hardening":
                if os.path.exists(hard):
                    from .harden.report import html_report
                    with open(hard, encoding="utf-8") as f:
                        self._send(200, html_report(json.load(f)), "text/html; charset=utf-8")
                else:
                    self._send(404, "No hardening scan yet. Run: attackguard harden", "text/plain")
            else:
                self._send(404, "not found", "text/plain")

        def do_POST(self):
            m = re.fullmatch(r"/api/alerts/(\d+)/resolve", self.path)
            # custom header blocks cross-site requests from other web pages (forces a CORS preflight we refuse)
            if m and self.headers.get("X-AttackGuard") == "1" and self._authed():
                store.set_status(int(m.group(1)), "resolved")
                self._send(200, json.dumps({"ok": True}), "application/json")
            else:
                self._send(403, "forbidden", "text/plain")

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer((host, port), H)
    url = f"http://{host}:{port}/"
    if background:
        import threading
        threading.Thread(target=srv.serve_forever, name="dashboard", daemon=True).start()
        print(f"AttackGuard dashboard: {url}")
        return srv
    print(f"AttackGuard dashboard: {url}  (Ctrl+C to stop)")
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
