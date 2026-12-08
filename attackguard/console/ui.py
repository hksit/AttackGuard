"""Web console page, style sheet and script. Served as separate files so the strict
Content-Security-Policy (no inline script or style) holds. All data from agents is inserted as text,
never as HTML."""

PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AttackGuard Console</title><link rel="stylesheet" href="/app.css"></head>
<body><div id="app"><div class="center mute">Loading...</div></div><script src="/app.js"></script></body></html>"""

CSS = r"""
:root{--bg:#0f1419;--card:#172029;--line:#26313d;--text:#e6edf3;--mute:#8b98a5;--acc:#58a6ff;--ok:#3fb950;
--low:#4aa3df;--medium:#e3b341;--high:#f0883e;--critical:#f85149}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text)}
a{color:var(--acc);text-decoration:none;cursor:pointer}a:hover{text-decoration:underline}
.center{display:grid;place-items:center;min-height:100vh}
.mute{color:var(--mute)}.small{font-size:12px}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
header{display:flex;align-items:center;gap:18px;padding:0 22px;border-bottom:1px solid var(--line);height:52px;position:sticky;top:0;background:var(--bg);z-index:2}
header h1{font-size:16px;margin:0;white-space:nowrap}header nav{display:flex;gap:2px;overflow-x:auto}
header nav a{padding:15px 11px;color:var(--mute);border-bottom:2px solid transparent;white-space:nowrap}
header nav a.on{color:var(--text);border-color:var(--acc);text-decoration:none}header .me{margin-left:auto;white-space:nowrap}
main{padding:18px 22px;display:grid;gap:16px;max-width:1500px}
.kpis{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:12px}
.k{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.k b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.k span{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.k.critical{border-left:4px solid var(--critical)}.k.high{border-left:4px solid var(--high)}.k.ok{border-left:4px solid var(--ok)}.k.medium{border-left:4px solid var(--medium)}
.row{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px;overflow:auto}
.card h2{font-size:13px;margin:0 0 10px;color:var(--mute);text-transform:uppercase;letter-spacing:.04em}
.card h3{font-size:14px;margin:14px 0 6px}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mute);font-weight:500;font-size:12px;white-space:nowrap}td.n,th.n{font-variant-numeric:tabular-nums;text-align:right}
tr.click{cursor:pointer}tr.click:hover{background:#1c2733}
.sev,.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;color:#0f1419;white-space:nowrap}
.sev.low{background:var(--low)}.sev.medium{background:var(--medium)}.sev.high{background:var(--high)}.sev.critical{background:var(--critical);color:#fff}
.pill.isolated{background:#a371f7;color:#fff}.pill.pro{background:#d29922}.pill.std{background:#30363d;color:#e6edf3}.pill.online{background:var(--ok)}.pill.offline{background:var(--medium)}.pill.revoked{background:#6e7681;color:#fff}
.ml{display:inline-block;min-width:34px;text-align:center;padding:1px 6px;border-radius:4px;font-size:12px;font-weight:600}
.ml0{background:#4a1d1d;color:#ffb4ae}.ml1{background:#4a3a12;color:#f5d67b}.ml2{background:#123a2b;color:#8fe0b0}.ml3{background:#0f4a2a;color:#b7f5cf}.mlx{background:#26313d;color:var(--mute)}
button,.btn{background:#26313d;color:var(--text);border:1px solid #34414f;border-radius:6px;padding:5px 12px;cursor:pointer;font:inherit;font-size:13px}
button.primary{background:#1f6feb;border-color:#1f6feb;color:#fff}button.danger{background:#5a1e1e;border-color:#8b2c2c}
button:disabled{opacity:.5;cursor:default}
input,select,textarea{background:#0f1419;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:6px 9px;font:inherit}
textarea{width:100%;min-height:90px;font-family:ui-monospace,Consolas,monospace;font-size:12px}
label{display:block;margin:8px 0 3px;color:var(--mute);font-size:12px}
.tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px}
.form{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:4px 14px;align-items:end}
.check{display:flex;gap:6px;align-items:center;color:var(--text);font-size:13px;margin:8px 0}
.note{background:#132235;border:1px solid #1f3a5a;border-radius:6px;padding:10px 12px}
.warn{background:#2d2312;border:1px solid #5a4517;border-radius:6px;padding:10px 12px}
.err{color:#ff9b93}.okc{color:var(--ok)}
.bar{display:flex;height:10px;border-radius:5px;overflow:hidden;background:#26313d;min-width:120px}
.bar i{display:block;height:100%}.bar .b0{background:#a2413a}.bar .b1{background:#b38a2b}.bar .b2{background:#2f8f5b}.bar .b3{background:#3fb950}
.spark{display:flex;align-items:flex-end;gap:3px;height:70px}.spark div{flex:1;display:flex;flex-direction:column-reverse;min-width:6px}
.spark i{display:block;width:100%}.spark i.low{background:var(--low)}.spark i.medium{background:var(--medium)}.spark i.high{background:var(--high)}.spark i.critical{background:var(--critical)}
.login{width:360px;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:26px}
.login input{width:100%}.login button{width:100%;margin-top:14px}
.toast{position:fixed;bottom:18px;right:18px;background:#26313d;border:1px solid #34414f;padding:10px 14px;border-radius:8px;max-width:420px;z-index:5}
.det{white-space:pre-wrap;color:var(--mute);font-size:12px}
@media(max-width:1000px){.kpis{grid-template-columns:repeat(3,1fr)}.row{grid-template-columns:1fr}}
"""

JS = r"""
'use strict';
const $=s=>document.querySelector(s);
function el(tag,attrs,...kids){const e=document.createElement(tag);for(const k in attrs||{}){const v=attrs[k];if(v===undefined||v===null||v===false)continue;
 if(k==='class')e.className=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(k==='value')e.value=v;else if(k==='checked')e.checked=v;else e.setAttribute(k,v===true?'':v);}
 for(const c of kids.flat()){if(c===undefined||c===null||c===false)continue;e.append(c instanceof Node?c:document.createTextNode(String(c)));}return e;}
let ME=null,VIEW='overview',ARG=null,TIMER=null;
const SEV=['critical','high','medium','low'];
function toast(msg,bad){const t=el('div',{class:'toast'+(bad?' err':'')},msg);document.body.append(t);setTimeout(()=>t.remove(),4500);}
async function api(path,body){const o={headers:{}};if(body!==undefined){o.method='POST';o.headers['Content-Type']='application/json';o.headers['X-CSRF-Token']=ME?ME.csrf:'';o.body=JSON.stringify(body);}
 const r=await fetch(path,o);if(r.status===401&&path!=='/api/me'){ME=null;render();throw new Error('signed out');}
 const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||('HTTP '+r.status));return j;}
const sev=s=>el('span',{class:'sev '+s},s);
const ml=l=>el('span',{class:'ml '+(l===null||l===undefined?'mlx':'ml'+l)},l===null||l===undefined?'n/a':'ML'+l);
const ago=t=>{if(!t)return'never';const s=(Date.now()-Date.parse(t.endsWith('Z')||t.includes('+')?t:t+'Z'))/1000;if(s<90)return Math.max(0,Math.round(s))+'s ago';if(s<5400)return Math.round(s/60)+' min ago';if(s<172800)return Math.round(s/3600)+' h ago';return Math.round(s/86400)+' days ago';};
const isAdmin=()=>ME&&ME.role==='admin';
function go(v,a){VIEW=v;ARG=a||null;location.hash=v+(a?'/'+a:'');render();}
window.addEventListener('hashchange',()=>{const [v,a]=location.hash.slice(1).split('/');if(v&&(v!==VIEW||a!=ARG)){VIEW=v;ARG=a||null;render();}});

async function start(){try{ME=await api('/api/me');}catch(e){ME=null;}const [v,a]=location.hash.slice(1).split('/');if(v){VIEW=v;ARG=a||null;}render();}

function loginView(){const err=el('div',{class:'err small'});
 const f=el('form',{class:'login',onsubmit:async e=>{e.preventDefault();err.textContent='';const b=f.querySelector('button');b.disabled=true;
  try{await api('/api/login',{user:f.user.value,password:f.password.value,code:f.code.value});ME=await api('/api/me');render();}
  catch(x){err.textContent=x.message;b.disabled=false;f.code.value='';}}},
  el('h2',{},'AttackGuard Console'),el('p',{class:'mute small'},'Sign in with your password and the 6-digit code from your authenticator app.'),
  el('label',{},'User name'),el('input',{name:'user',autocomplete:'username',required:true,autofocus:true}),
  el('label',{},'Password'),el('input',{name:'password',type:'password',autocomplete:'current-password',required:true}),
  el('label',{},'Authenticator code'),el('input',{name:'code',inputmode:'numeric',autocomplete:'one-time-code',pattern:'[0-9 ]{6,7}',required:true}),
  el('button',{class:'primary'},'Sign in'),err);
 return el('div',{class:'center'},f);}

const NAV=[['overview','Overview'],['machines','Machines'],['alerts','Alerts'],['blocks','Blocking'],['enrol','Add machines'],['settings','Alerts & feeds'],['users','Users'],['audit','Audit log']];
async function render(){clearInterval(TIMER);const app=$('#app');
 if(!ME){app.replaceChildren(loginView());return;}
 const nav=el('nav',{},NAV.map(([k,t])=>el('a',{class:VIEW===k||(VIEW==='machine'&&k==='machines')?'on':'',onclick:()=>go(k)},t)));
 const main=el('main',{},el('div',{class:'mute'},'Loading...'));
 app.replaceChildren(el('header',{},el('h1',{},'AttackGuard Console'),nav,el('span',{class:'me mute small'},ME.user+' ('+ME.role+') ',
   el('a',{onclick:async()=>{await api('/api/logout',{});ME=null;render();}},'Sign out'))),main);
 const fn={overview,machines,machine,alerts,blocks,enrol,settings,users,audit}[VIEW]||overview;
 const draw=async()=>{try{main.replaceChildren(...[await fn(ARG)].flat().filter(x=>x));}catch(e){if(ME)main.replaceChildren(el('div',{class:'err'},e.message));}};
 await draw();if(['overview','machines','alerts','machine'].includes(VIEW))TIMER=setInterval(()=>{if(!document.querySelector('input:focus,select:focus,textarea:focus'))draw();},30000);}

async function overview(){const o=await api('/api/overview');const s=o.open||{};
 const k=(c,n,l,click)=>el('div',{class:'k '+c+(click?' click':''),onclick:click},el('b',{},String(n??0)),el('span',{},l));
 const kp=el('section',{class:'kpis'},k('ok',o.agents.online,'machines online'),k(o.agents.offline?'medium':'ok',o.agents.offline,'offline',()=>go('machines')),
  k('critical',s.critical,'open critical',()=>go('alerts')),k('high',s.high,'open high',()=>go('alerts')),k('',o.blocks,'IPs blocked everywhere',()=>go('blocks')),k('',o.threat_entries,'threat-intel entries',()=>go('settings')));
 // 14-day alert chart
 const days=[];for(let i=13;i>=0;i--){const d=new Date(Date.now()-i*864e5).toISOString().slice(0,10);days.push(d);}
 const by={};for(const r of o.daily){(by[r.d]=by[r.d]||{})[r.severity]=r.n;}const max=Math.max(1,...days.map(d=>SEV.reduce((a,s)=>a+((by[d]||{})[s]||0),0)));
 const spark=el('div',{class:'spark'},days.map(d=>{const col=el('div',{title:d});for(const s of [...SEV].reverse()){const n=(by[d]||{})[s]||0;if(n){const i=el('i',{class:s,title:d+': '+n+' '+s});i.style.height=(n/max*70)+'px';col.append(i);}}return col;}));
 const top=el('table',{},el('tr',{},el('th',{},'Attacker IP'),el('th',{class:'n'},'Machines'),el('th',{class:'n'},'Alerts'),el('th',{},'Last seen'),el('th',{})),
  o.top_ips.map(t=>el('tr',{},el('td',{class:'mono'},t.ip),el('td',{class:'n'},t.machines),el('td',{class:'n'},t.n),el('td',{class:'small mute'},ago(t.last)),
   el('td',{},t.blocked?el('span',{class:'okc small'},'blocked'):(isAdmin()?el('button',{onclick:async e=>{e.target.disabled=true;try{await api('/api/blocks',{ip:t.ip,reason:'blocked from overview ('+t.n+' alerts)',hours:0});toast('Blocked '+t.ip+' on every machine');render();}catch(x){toast(x.message,true);e.target.disabled=false;}}},'Block everywhere'):'')))));
 if(!o.top_ips.length)top.append(el('tr',{},el('td',{class:'mute',colspan:5},'No attacking addresses in the last 7 days.')));
 const e8=el('table',{},el('tr',{},el('th',{},'Essential Eight strategy'),el('th',{},'Lowest'),el('th',{},'Machines at ML0 / 1 / 2 / 3')),
  o.e8.map(r=>{const bar=el('div',{class:'bar',title:r.by_level.map((n,i)=>'ML'+i+': '+n).join(', ')});r.by_level.forEach((n,i)=>{if(n){const x=el('i',{class:'b'+i});x.style.width=(n/Math.max(1,r.machines)*100)+'%';bar.append(x);}});
   return el('tr',{},el('td',{},r.name),el('td',{},ml(r.min)),el('td',{},r.machines?bar:el('span',{class:'mute small'},'no data')));}));
 const worst=el('table',{},el('tr',{},el('th',{},'Machine'),el('th',{},'Status'),el('th',{class:'n'},'Critical'),el('th',{class:'n'},'High'),el('th',{class:'n'},'Open')),
  o.worst.filter(a=>a.open_alerts).map(a=>el('tr',{class:'click',onclick:()=>go('machine',a.id)},el('td',{},a.hostname),el('td',{},el('span',{class:'pill '+a.status},a.status)),el('td',{class:'n'},a.open_critical),el('td',{class:'n'},a.open_high),el('td',{class:'n'},a.open_alerts))));
 if(!o.worst.some(a=>a.open_alerts))worst.append(el('tr',{},el('td',{class:'mute',colspan:5},'No open alerts. ')));
 const first=(o.agents.online+o.agents.offline)===0?el('div',{class:'note'},'No machines yet. Go to ',el('a',{onclick:()=>go('enrol')},'Add machines'),' to connect your first one.'):null;
 return [first,kp,el('section',{class:'row'},el('div',{class:'card'},el('h2',{},'Alerts, last 14 days'),spark,el('div',{class:'small mute'},'Last 24 h: '+SEV.map(s=>((o.alerts_24h||{})[s]||0)+' '+s).join(', '))),el('div',{class:'card'},el('h2',{},'Machines needing attention'),worst)),
  el('section',{class:'row'},el('div',{class:'card'},el('h2',{},'Top attackers (7 days)'),top),el('div',{class:'card'},el('h2',{},'ASD Essential Eight across your machines'),e8))];}

function edition(a){return a.edition==='pro'?el('span',{class:'pill pro'},'Pro'):a.pro?[el('span',{class:'pill std'},'Standard'),' ',el('span',{class:'pill pro',title:'Pro agent '+a.pro.status},'+ Pro')]:el('span',{class:'pill std'},'Standard');}
async function machines(){const all=await api('/api/agents');const rows=all.filter(a=>!a.part_of);const STR=['patch_apps','patch_os','mfa','admin','app_control','macros','app_hardening','backups'];
 const SH=['Patch apps','Patch OS','MFA','Admin','App ctrl','Macros','App hard.','Backups'];
 const t=el('table',{},el('tr',{},el('th',{},'Machine'),el('th',{},'Edition'),el('th',{},'OS'),el('th',{},'Status'),el('th',{},'Last seen'),el('th',{class:'n'},'Open alerts'),SH.map(s=>el('th',{},s)),el('th',{},'Blocks')),
  rows.map(a=>el('tr',{class:'click',onclick:()=>go('machine',a.id)},el('td',{},el('b',{},a.hostname),el('div',{class:'small mute'},a.addr||'')),el('td',{},edition(a),a.pro&&a.pro.status!=='online'?el('div',{class:'small err'},'Pro agent '+a.pro.status):null),el('td',{class:'small'},a.os+' ',el('span',{class:'mute'},a.version)),
   el('td',{},el('span',{class:'pill '+a.status},a.status),a.isolate?[' ',el('span',{class:'pill isolated'},'isolated')]:null),el('td',{class:'small mute'},ago(a.last_seen)),el('td',{class:'n'},a.open_critical?el('span',{class:'sev critical'},a.open_alerts):String(a.open_alerts+(a.pro?a.pro.open_alerts:0))),
   STR.map(k=>el('td',{},a.maturity?ml(a.maturity[k]):el('span',{class:'mute small'},'-'))),
   el('td',{class:'small'},a.status==='revoked'?'':(a.block_errors?el('span',{class:'err'},a.block_errors+' failed'):a.blocks_synced?el('span',{class:'okc'},'in sync'):el('span',{class:'mute'},'syncing'))))));
 if(!rows.length)t.append(el('tr',{},el('td',{colspan:15,class:'mute'},'No machines yet. Use Add machines.')));
 return el('section',{class:'card'},el('h2',{},'Machines ('+rows.length+')'),t,el('p',{class:'small mute'},'Maturity levels are indicative, from automated checks on each machine. Open a machine for the full ASD report and what to fix.'));}

async function machine(id){const a=await api('/api/agents/'+id);const h=a.hardening;
 const info=el('table',{},[['Host',a.hostname],['Operating system',a.os_detail||a.os],['Edition',a.edition==='pro'?'Pro':(a.pro?'Standard + Pro':'Standard')],['AttackGuard version',a.version],['Address',a.addr],['Enrolled',a.enrolled_at],['Last check-in',a.last_seen+' ('+ago(a.last_seen)+')'],['Certificate expires',a.cert_expires],['Agent id',a.id]].map(([k,v])=>el('tr',{},el('th',{},k),el('td',{class:k==='Agent id'?'mono':''},v||'-'))));
 const link=a.pro?el('p',{class:'small'},'This machine also runs the AttackGuard Pro agent ('+a.pro.status+'). ',el('a',{href:'#',onclick:e=>{e.preventDefault();go('machine',a.pro.id);}},'Open the Pro agent')):a.part_of?el('p',{class:'small'},'Pro agent on '+(a.part_of_name||'its machine')+'. ',el('a',{href:'#',onclick:e=>{e.preventDefault();go('machine',a.part_of);}},'Open the machine')):null;
 const iso=el('div',{class:a.isolate?'warn':'note'},el('b',{},a.isolate?'This machine is ISOLATED from the network.':'Network isolation'),
  el('p',{class:'small'},a.isolate?'Only its link to this console is open. Status reported by the machine: '+(a.isolation||'-'):'If this machine may be compromised, isolate it: every network connection in and out is cut (including an attacker\'s open session) except its link to this console, so it keeps reporting and you can release it here. Works on Windows, macOS and Linux.'),
  isAdmin()&&!a.revoked?el('button',{class:a.isolate?'primary':'danger',onclick:async e=>{
   if(!confirm(a.isolate?'Release '+a.hostname+' and restore its network?':'Isolate '+a.hostname+' from the network now? People using it will lose network access until you release it.'))return;
   e.target.disabled=true;try{await api('/api/agents/'+id+'/isolate',{on:!a.isolate});toast(a.isolate?'Releasing at its next check-in (within a minute)':'Isolating at its next check-in (within a minute)');render();}catch(x){toast(x.message,true);e.target.disabled=false;}}},a.isolate?'Release from isolation':'Isolate machine'):null);
 const acts=isAdmin()?el('div',{class:'tools'},a.revoked?el('button',{class:'danger',onclick:async()=>{if(!confirm('Delete this machine and its alerts from the console?'))return;await api('/api/agents/'+id+'/delete',{});go('machines');}},'Delete from console')
  :el('button',{class:'danger',onclick:async()=>{if(!confirm('Revoke '+a.hostname+'? It will no longer be able to report until enrolled again.'))return;await api('/api/agents/'+id+'/revoke',{});render();}},'Revoke machine')):null;
 let hard=el('div',{class:'mute'},'No hardening scan received yet. The service runs one at start-up and then daily.');
 if(h){const fails=h.checks.filter(c=>c.status==='FAIL'||c.status==='WARN');
  hard=el('div',{},el('div',{class:'tools'},el('span',{class:'small mute'},'Scanned '+h.generated+' - '+h.role),el('a',{href:'/api/agents/'+id+'/report',target:'_blank',rel:'noopener'},'Open full ASD report')),
   el('table',{},el('tr',{},el('th',{},'Strategy'),el('th',{},'Maturity'),el('th',{class:'n'},'Fail'),el('th',{class:'n'},'Warn'),el('th',{class:'n'},'To confirm')),
    Object.values(h.maturity).map(m=>el('tr',{},el('td',{},m.name),el('td',{},ml(m.level),m.unverified_above?' *':''),el('td',{class:'n'},m.fail),el('td',{class:'n'},m.warn),el('td',{class:'n'},m.manual)))),
   el('h3',{},'What to fix ('+fails.length+')'),el('table',{},fails.map(c=>el('tr',{},el('td',{},el('span',{class:'sev '+(c.status==='FAIL'?'high':'medium')},c.status)),el('td',{},el('b',{},c.title),el('div',{class:'det'},c.evidence),el('div',{class:'small'},c.fix),c.fix_id?el('div',{class:'small mute'},'Automatic fix on the machine: attackguard harden --fix '+c.fix_id):null)))));}
 const bs=Object.entries(a.block_status||{});
 return [el('div',{},el('a',{onclick:()=>go('machines')},'< All machines')),el('section',{class:'row'},el('div',{class:'card'},el('h2',{},a.hostname),info,link,acts),
  el('div',{class:'card'},el('h2',{},'Shared blocks on this machine'),bs.length?el('table',{},bs.map(([ip,s])=>el('tr',{},el('td',{class:'mono'},ip),el('td',{class:s==='ok'?'okc':s==='suggested'?'mute':'err'},s)))):el('div',{class:'mute'},'None.'))),
  el('section',{class:'card'},el('h2',{},'Contain a compromised machine'),iso),
  el('section',{class:'card'},el('h2',{},'ASD Essential Eight'),hard),el('section',{class:'card'},el('h2',{},'Recent alerts'),alertTable(a.recent_alerts.map(x=>Object.assign(x,{hostname:a.hostname}))))];}

function alertTable(rows,reload){const t=el('table',{},el('tr',{},el('th',{},'Time (UTC)'),el('th',{},'Machine'),el('th',{},'Severity'),el('th',{},'Alert'),el('th',{},'IP'),el('th',{},'User'),el('th',{})));
 for(const a of rows){const det=el('tr',{class:'hidden'});let open=false;
  const tr=el('tr',{class:'click',onclick:()=>{open=!open;det.replaceChildren(...(open?[el('td',{colspan:7},el('div',{class:'det'},a.detail),el('div',{class:'small mute'},'Rule '+a.rule+' | MITRE '+(a.mitre||'-')+' | source '+(a.source||'-')),a.evidence?el('div',{class:'mono mute'},a.evidence):null)]:[]));}},
   el('td',{class:'small'},(a.ts||'').replace('T',' ').slice(0,19)),el('td',{},a.hostname||''),el('td',{},sev(a.severity)),el('td',{},a.title),el('td',{class:'mono'},a.ip||''),el('td',{},a.user||''),
   el('td',{},a.status==='new'?el('button',{onclick:async e=>{e.stopPropagation();await api('/api/alerts/'+a.id+'/status',{status:'resolved'});tr.remove();det.remove();}},'Resolve'):el('span',{class:'small mute'},a.status)));
  t.append(tr,det);}
 if(!rows.length)t.append(el('tr',{},el('td',{colspan:7,class:'mute'},'No alerts.')));return t;}

async function alerts(){const f=el('div',{class:'tools'});const box=el('div');
 const fs=el('select',{},el('option',{value:''},'All severities'),SEV.map(s=>el('option',{},s)));const fq=el('input',{placeholder:'IP, user, machine or text'});
 const fa=el('input',{type:'checkbox'});let rows=[];
 const load=async()=>{const p=new URLSearchParams();if(fs.value)p.set('severity',fs.value);if(fq.value)p.set('q',fq.value);if(fa.checked)p.set('all','1');rows=await api('/api/alerts?'+p);box.replaceChildren(alertTable(rows));};
 fs.onchange=load;fa.onchange=load;let tm;fq.oninput=()=>{clearTimeout(tm);tm=setTimeout(load,300);};
 f.append(fs,fq,el('label',{class:'check'},fa,'include resolved'),isAdmin()?el('button',{onclick:async()=>{const ids=rows.filter(r=>r.status==='new').map(r=>r.id);if(!ids.length||!confirm('Mark '+ids.length+' shown alerts as resolved?'))return;await api('/api/alerts/bulk',{ids,status:'resolved'});load();}},'Resolve all shown'):null);
 await load();return el('section',{class:'card'},el('h2',{},'Alerts from all machines'),f,box);}

async function blocks(){const b=await api('/api/blocks');const s=await api('/api/settings');
 const form=isAdmin()?el('form',{class:'tools',onsubmit:async e=>{e.preventDefault();try{await api('/api/blocks',{ip:form.ip.value,reason:form.reason.value,hours:form.hours.value});toast('Blocked on every machine at their next check-in');render();}catch(x){toast(x.message,true);}}},
  el('input',{name:'ip',placeholder:'IP address',required:true}),el('input',{name:'reason',placeholder:'Reason'}),el('select',{name:'hours'},[['0','Permanent'],['24','24 hours'],['168','7 days'],['720','30 days']].map(([v,t])=>el('option',{value:v},t))),el('button',{class:'primary'},'Block on every machine')):null;
 const t=el('table',{},el('tr',{},el('th',{},'IP'),el('th',{},'Reason'),el('th',{},'By'),el('th',{},'Added'),el('th',{},'Expires'),el('th',{})),
  b.blocks.map(x=>el('tr',{},el('td',{class:'mono'},x.ip),el('td',{},x.reason),el('td',{},x.created_by),el('td',{class:'small'},x.created_at),el('td',{class:'small'},x.expires_at||'never'),
   el('td',{},isAdmin()?el('button',{onclick:async()=>{await api('/api/blocks/'+x.ip+'/delete',{});toast('Unblocking on every machine');render();}},'Unblock'):''))));
 if(!b.blocks.length)t.append(el('tr',{},el('td',{colspan:6,class:'mute'},'Nothing blocked yet.')));
 const p=s.policy;
 const pol=isAdmin()?el('form',{onsubmit:async e=>{e.preventDefault();const body={auto_block_min_severity:pol.sev.value,auto_block_multi_machine:pol.multi.checked,auto_block_hours:pol.hours.value,block_lan:pol.lan.checked,auto_block_lan_min_severity:pol.lansev.value,auto_isolate:pol.iso.checked,allowlist:pol.allow.value};
  if(pol.allow.value.split(/[\n,]/).map(x=>x.trim()).filter(x=>x).sort().join()!==p.allowlist.slice().sort().join()){const code=prompt('Changing the protected list needs a new 6-digit code from your authenticator app:');if(!code)return;body.code=code;}
  try{await api('/api/settings/policy',body);toast('Saved');render();}catch(x){toast(x.message,true);}}},
  el('div',{class:'form'},el('div',{},el('label',{},'Automatically block attackers when an alert is at least'),el('select',{name:'sev'},['critical','high','medium','off'].map(v=>el('option',{value:v,selected:p.auto_block_min_severity===v},v==='off'?'never':v)))),
   el('div',{},el('label',{},'Automatic blocks expire after (hours, 0 = never)'),el('input',{name:'hours',type:'number',min:0,value:p.auto_block_hours}))),
  el('label',{class:'check'},el('input',{type:'checkbox',name:'multi',checked:p.auto_block_multi_machine}),'Block an address that attacks 2 or more of my machines'),
  el('h3',{},'Attackers inside your network'),
  el('label',{class:'check'},el('input',{type:'checkbox',name:'lan',checked:p.block_lan}),'Allow blocking addresses inside my network (a compromised PC or device)'),
  el('div',{class:'form'},el('div',{},el('label',{},'Automatically block an INTERNAL attacker when an alert is at least'),el('select',{name:'lansev'},['critical','high','off'].map(v=>el('option',{value:v,selected:p.auto_block_lan_min_severity===v},v==='off'?'never (block by hand only)':v))))),
  el('label',{class:'check'},el('input',{type:'checkbox',name:'iso',checked:p.auto_isolate}),'If that device runs AttackGuard, also isolate it from the network automatically'),
  el('h3',{},'Protected addresses (never blocked)'),
  el('label',{},'Your router/gateway, DNS servers, important servers and admin PCs; one address or range per line. The console itself and the computer you are using now are always protected. Changing this list needs a new authenticator code, is logged, and raises an alert.'),el('textarea',{name:'allow'},p.allowlist.join('\n')),
  el('div',{class:'tools'},el('button',{class:'primary'},'Save blocking rules'))):null;
 return [el('section',{class:'card'},el('h2',{},'Blocked on every machine'),el('p',{class:'small mute'},'Each machine applies this list to its own firewall at its next check-in (every minute). Addresses inside your network can be blocked too; each machine still never blocks its own gateway, DNS servers or the console. Machines set to "apply_shared_blocks": "suggest" only write the commands for you to run.'),form,t),
  pol?el('section',{class:'card'},el('h2',{},'Automatic blocking'),pol):null];}

async function enrol(){const s=await api('/api/settings');const out=el('div');
 const form=isAdmin()?el('form',{class:'tools',onsubmit:async e=>{e.preventDefault();try{const r=await api('/api/enroll-tokens',{hours:form.hours.value,uses:form.uses.value,note:form.note.value});
   out.replaceChildren(el('div',{class:'note'},el('b',{},'Enrolment token (shown once, valid until '+r.expires+' UTC):'),el('p',{class:'mono'},r.token),
    el('p',{},'On each machine, after installing AttackGuard, run as Administrator / root:'),el('p',{class:'mono'},'attackguard agent enroll '+r.token),
    el('p',{class:'small mute'},'Windows installer, silent: AttackGuard-setup.exe /VERYSILENT /ENROLL='+r.token)));}catch(x){toast(x.message,true);}}},
  el('select',{name:'uses'},[['1','1 machine'],['10','up to 10 machines'],['50','up to 50 machines'],['500','up to 500 machines']].map(([v,t])=>el('option',{value:v},t))),
  el('select',{name:'hours'},[['24','valid 24 hours'],['4','valid 4 hours'],['168','valid 7 days']].map(([v,t])=>el('option',{value:v},t))),
  el('input',{name:'note',placeholder:'Note, e.g. "office laptops"'}),el('button',{class:'primary'},'Create enrolment token')):el('p',{class:'mute'},'Only admins can create enrolment tokens.');
 const tk=el('table',{},el('tr',{},el('th',{},'Created by'),el('th',{},'Created'),el('th',{},'Expires'),el('th',{class:'n'},'Uses left'),el('th',{},'Note')),s.tokens.map(t=>el('tr',{},el('td',{},t.created_by),el('td',{class:'small'},t.created_at),el('td',{class:'small'},t.expires_at),el('td',{class:'n'},t.uses_left),el('td',{},t.note))));
 return [el('section',{class:'card'},el('h2',{},'Add machines'),el('ol',{},el('li',{},'Install AttackGuard on the machine (Windows, macOS or Linux installer).'),el('li',{},'Create an enrolment token below.'),el('li',{},'Run the enrol command on the machine. It appears under Machines within a minute.')),
   el('p',{class:'small mute'},'The token contains this console\'s address ('+s.agent_url+') and certificate fingerprint, so the machine can verify it is talking to your console. The machine creates its own private key; it never leaves the machine.'),form,out),
  el('section',{class:'card'},el('h2',{},'Unused tokens'),tk),
  el('section',{class:'card'},el('h2',{},'Console certificate'),el('p',{class:'small'},'Fingerprint (SHA-256): ',el('span',{class:'mono'},s.ca_fingerprint)),el('p',{class:'small mute'},'To stop browser warnings for this console, install ',el('a',{href:'/ca.crt'},'the console CA certificate'),' as a trusted root on admin PCs, or set admin_cert / admin_key in console.json to a certificate from your own CA.'))];}

async function settings(){const s=await api('/api/settings');const I=s.integrations;const errs=s.integration_errors||{};
 const field=(ch,k,label,type)=>el('div',{},el('label',{},label),el('input',{name:ch+'.'+k,type:type||'text',value:Array.isArray(I[ch][k])?I[ch][k].join(', '):I[ch][k]}));
 const sevSel=ch=>el('div',{},el('label',{},'Send alerts at least'),el('select',{name:ch+'.min_severity'},SEV.slice().reverse().map(v=>el('option',{value:v,selected:I[ch].min_severity===v},v))));
 const on=ch=>el('label',{class:'check'},el('input',{type:'checkbox',name:ch+'.enabled',checked:I[ch].enabled}),'On');
 const test=ch=>el('button',{type:'button',onclick:async e=>{e.target.disabled=true;try{await save();const r=await api('/api/settings/test',{channel:ch});toast(r.ok?'Test sent to '+ch:'Failed: '+r.error,!r.ok);}catch(x){toast(x.message,true);}e.target.disabled=false;}},'Save & send test');
 const block=(ch,title,help,...fields)=>el('div',{class:'card'},el('h2',{},title),el('p',{class:'small mute'},help),on(ch),el('div',{class:'form'},sevSel(ch),...fields),errs[ch]?el('p',{class:'err small'},'Last error: '+errs[ch]):null,el('div',{class:'tools'},test(ch)));
 const form=el('form',{onsubmit:async e=>{e.preventDefault();try{await save();toast('Saved');}catch(x){toast(x.message,true);}}},
  block('email','Email','Any SMTP server, e.g. Microsoft 365 (smtp.office365.com, 587) or Google Workspace.',field('email','smtp_host','SMTP server'),field('email','smtp_port','Port','number'),field('email','username','User name'),field('email','password','Password','password'),field('email','from','From'),field('email','to','To (comma separated)')),
  block('teams','Microsoft Teams','In Teams: channel > Workflows > "Post to a channel when a webhook request is received". Paste the URL it gives you.',field('teams','url','Workflow URL','password')),
  block('slack','Slack','Slack app > Incoming Webhooks > add to a channel. Paste the webhook URL.',field('slack','url','Webhook URL','password')),
  block('webhook','Other webhook','Posts JSON {"source","alert"} to any HTTPS address (ticketing, PSA, automation).',field('webhook','url','URL','password')),
  block('syslog','SIEM (syslog)','RFC 5424 syslog in CEF or JSON. Works with Microsoft Sentinel (via AMA / CEF connector), Splunk, Elastic, Wazuh, Graylog and QRadar.',field('syslog','host','Syslog host'),field('syslog','port','Port','number'),
   el('div',{},el('label',{},'Protocol'),el('select',{name:'syslog.protocol'},['udp','tcp','tls'].map(v=>el('option',{selected:I.syslog.protocol===v},v)))),el('div',{},el('label',{},'Format'),el('select',{name:'syslog.format'},['cef','json'].map(v=>el('option',{selected:I.syslog.format===v},v))))),
  isAdmin()?el('div',{class:'tools'},el('button',{class:'primary'},'Save all')):null);
 async function save(){const out={};for(const x of form.elements){if(!x.name||!x.name.includes('.'))continue;const [ch,k]=x.name.split('.');(out[ch]=out[ch]||{})[k]=x.type==='checkbox'?x.checked:x.value;}await api('/api/settings/integrations',out);}
 const F=s.feeds;
 const ft=el('table',{},el('tr',{},el('th',{},'On'),el('th',{},'Feed'),el('th',{class:'n'},'Entries'),el('th',{},'Updated'),el('th',{})),
  Object.entries(F).map(([k,f])=>el('tr',{},el('td',{},el('input',{type:'checkbox','data-feed':k,checked:f.enabled})),el('td',{},f.name,el('div',{class:'small mute mono'},f.url),f.terms?el('a',{class:'small',href:f.terms,target:'_blank',rel:'noopener noreferrer'},'terms of use'):null,f.error?el('div',{class:'err small'},f.error):null),
   el('td',{class:'n'},f.count??'-'),el('td',{class:'small mute'},f.last_ok?ago(f.last_ok):'-'),el('td',{},f.builtin?'':el('button',{onclick:async()=>{await api('/api/settings/feeds',{feeds:{[k]:{delete:true}}});render();}},'Remove')))));
 const custom=el('div',{class:'tools'},el('input',{placeholder:'id, e.g. myfeed',id:'cid'}),el('input',{placeholder:'https://... (one IP or CIDR per line)',id:'curl',size:50}));
 const manual=el('textarea',{placeholder:'One IP or range per line, e.g. 203.0.113.7 or 198.51.100.0/24'},s.manual_threat_ips.join('\n'));
 const feedsCard=el('section',{class:'card'},el('h2',{},'Threat-intelligence IP feeds'),el('p',{class:'small mute'},'Machines raise a "Known-bad IP" alert when an address on these lists touches them. Feeds update every 6 hours. Check each provider\'s terms for commercial use before turning it on.'),ft,
  el('h3',{},'Add your own feed'),custom,el('h3',{},'Your own bad IPs'),manual,
  isAdmin()?el('div',{class:'tools'},el('button',{class:'primary',onclick:async()=>{const feeds={};for(const c of ft.querySelectorAll('input[data-feed]'))feeds[c.dataset.feed]=Object.assign({},F[c.dataset.feed],{enabled:c.checked});
   const id=$('#cid').value.trim(),u=$('#curl').value.trim();if(id&&u)feeds[id]={name:id,url:u,enabled:true};
   try{await api('/api/settings/feeds',{feeds,manual_threat_ips:manual.value});toast('Saved. Downloading feeds now...');setTimeout(render,4000);}catch(x){toast(x.message,true);}}},'Save feeds')):null);
 return [el('section',{},form),feedsCard];}

async function users(){const u=await api('/api/users');const out=el('div');
 const t=el('table',{},el('tr',{},el('th',{},'User'),el('th',{},'Role'),el('th',{},'Last sign-in'),el('th',{})),u.map(x=>el('tr',{},el('td',{},x.name),el('td',{},x.role),el('td',{class:'small mute'},x.last_login||'never'),
  el('td',{},isAdmin()?[x.locked?el('button',{onclick:async()=>{await api('/api/users/'+x.name+'/unlock',{});render();}},'Unlock'):null,' ',x.name!==ME.user?el('button',{class:'danger',onclick:async()=>{if(confirm('Delete user '+x.name+'?')){await api('/api/users/'+x.name+'/delete',{});render();}}},'Delete'):null]:''))));
 const f=isAdmin()?el('form',{onsubmit:async e=>{e.preventDefault();try{const r=await api('/api/users',{name:f.name.value,password:f.pw.value,role:f.role.value});
   out.replaceChildren(el('div',{class:'note'},el('b',{},'Give these to '+f.name.value+' privately. They are shown once.'),el('p',{},'Add to an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password...) with this key:'),el('p',{class:'mono'},r.totp_secret),el('p',{class:'small mute'},'or the setup link: '),el('p',{class:'mono small'},r.otpauth)));f.reset();}catch(x){toast(x.message,true);}}},
  el('div',{class:'form'},el('div',{},el('label',{},'User name'),el('input',{name:'name',required:true})),el('div',{},el('label',{},'Password (12+ characters)'),el('input',{name:'pw',type:'password',required:true,minlength:12,autocomplete:'new-password'})),
   el('div',{},el('label',{},'Role'),el('select',{name:'role'},el('option',{value:'viewer'},'viewer (can look and resolve alerts)'),el('option',{value:'admin'},'admin (can change everything)'))),el('div',{},el('button',{class:'primary'},'Add user')))):null;
 return [el('section',{class:'card'},el('h2',{},'Users'),t,el('p',{class:'small mute'},'Every user signs in with a password and an authenticator-app code. 5 wrong attempts lock the account for 15 minutes.')),isAdmin()?el('section',{class:'card'},el('h2',{},'Add a user'),f,out):null];}

async function audit(){const rows=await api('/api/audit');
 return el('section',{class:'card'},el('h2',{},'Audit log (last 500)'),el('table',{},el('tr',{},el('th',{},'Time (UTC)'),el('th',{},'User'),el('th',{},'From'),el('th',{},'Action'),el('th',{},'Detail')),rows.map(r=>el('tr',{},el('td',{class:'small'},r.ts),el('td',{},r.user),el('td',{class:'mono'},r.ip),el('td',{},r.action),el('td',{class:'small mute'},r.detail)))));}
start();
"""
