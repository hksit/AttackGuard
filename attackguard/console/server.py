"""AttackGuard Console server.

Two HTTPS listeners:
  * agent port (default 8443): agents connect with their client certificate (mutual TLS). Only /api/v1/ca and
    /api/v1/enroll work without one; enrolment needs a one-time token created by an admin.
  * admin port (default 8444): the web console for people. Password + authenticator-app code (TOTP) sign-in,
    session cookie (Secure, HttpOnly, SameSite=Strict), CSRF token on every change, admin/viewer roles,
    source-address allowlist, and an audit log of every change.
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .. import __version__
from ..detectors import SEV_ORDER
from . import auth, feeds, integrations, pki, ui
from .db import DB, now_iso

DEFAULT_CONFIG = {
    "names": [],                       # DNS names / IPs agents use to reach the console (in the server certificate)
    "agent_host": "0.0.0.0", "agent_port": 8443,
    "admin_host": "0.0.0.0", "admin_port": 8444,
    "admin_allow": ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"],
    "admin_cert": "", "admin_key": "",  # optional: your own trusted certificate for the web console
    "checkin_seconds": 60,
    "retention_days": 365,
    "session_idle_minutes": 30, "session_max_hours": 12,
    "feed_refresh_hours": 6,
}
POLICY_DEFAULTS = {
    "auto_block_min_severity": "critical",   # alerts at/above this block the attacker on every machine ("off" = never)
    "block_lan": True,                        # addresses inside your network may be blocked (compromised devices)
    "auto_block_lan_min_severity": "critical",  # automatic blocking of an INTERNAL attacker ("off" = only by hand)
    "auto_isolate": True,                     # ...and if that device runs AttackGuard, isolate it too
    "auto_block_multi_machine": True,         # an IP attacking 2+ machines is blocked everywhere
    "auto_block_hours": 168,                  # auto blocks expire after 7 days (0 = never)
    "allowlist": [],                          # protected: never blocked (gateway, DNS, servers, admin PCs)
}
MAX_BODY = 8 * 1024 * 1024
MAX_ALERTS_PER_CHECKIN = 1000
UUID_RE = re.compile(r"^[0-9a-f]{32}$")


def is_internal(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return a.is_private and not (a.is_loopback or a.is_link_local or a.is_unspecified)


def _ip_ok_to_block(ip, protected, lan_ok=False):
    """Loopback, link-local, multicast and the protected list are never blocked. Addresses inside the
    network only when LAN blocking is on (an attacker who got into a device on your network)."""
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
        return False
    if (a.is_private and not lan_ok) or (a.is_reserved and not a.is_private):
        return False
    return not any(a in ipaddress.ip_network(n, strict=False) for n in protected)


def default_dir():
    from ..config import system_paths
    return os.environ.get("ATTACKGUARD_CONSOLE_DIR") or os.path.join(system_paths()[1], "console-server")


# ====================================================================== setup
def init(directory, names, agent_port=8443, admin_port=8444, force=False):
    """Create the console's CA, server certificate, config and database."""
    os.makedirs(directory, exist_ok=True)
    if os.name != "nt":
        os.chmod(directory, 0o700)
    cfg_path = os.path.join(directory, "console.json")
    if os.path.exists(cfg_path) and not force:
        raise FileExistsError(f"{cfg_path} exists (use --force to start again: all agents must re-enrol)")
    names = [n.strip() for n in names if n.strip()]
    if not names:
        names = [socket.getfqdn() or "localhost"]
    for extra in ("localhost", "127.0.0.1"):
        if extra not in names:
            names.append(extra)
    ca_key, ca_cert = pki.create_ca()
    s_key, s_cert = pki.server_cert(ca_key, ca_cert, names)
    pki.write_private(os.path.join(directory, "ca.key"), pki.key_pem(ca_key))
    with open(os.path.join(directory, "ca.crt"), "wb") as f:
        f.write(pki.cert_pem(ca_cert))
    pki.write_private(os.path.join(directory, "server.key"), pki.key_pem(s_key))
    with open(os.path.join(directory, "server.crt"), "wb") as f:
        f.write(pki.cert_pem(s_cert) + pki.cert_pem(ca_cert))
    cfg = dict(DEFAULT_CONFIG, names=names, agent_port=agent_port, admin_port=admin_port)
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    db_path = os.path.join(directory, "console.db")
    if force and os.path.exists(db_path):
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(db_path + suffix):
                os.remove(db_path + suffix)
    DB(db_path)
    if os.name != "nt":
        os.chmod(db_path, 0o600)
    return cfg, pki.fingerprint(ca_cert)


def load_config(directory):
    with open(os.path.join(directory, "console.json"), encoding="utf-8") as f:
        return dict(DEFAULT_CONFIG, **json.load(f))


# ====================================================================== core
class Console:
    def __init__(self, directory):
        self.dir = directory
        self.cfg = load_config(directory)
        self.db = DB(os.path.join(directory, "console.db"))
        with open(os.path.join(directory, "ca.key"), "rb") as f:
            self.ca_key = pki.load_key(f.read())
        with open(os.path.join(directory, "ca.crt"), "rb") as f:
            self.ca_pem = f.read()
        self.ca_cert = pki.load_cert(self.ca_pem)
        self.ca_fp = pki.fingerprint(self.ca_cert)
        self.admin_allow = [ipaddress.ip_network(n, strict=False) for n in self.cfg["admin_allow"]]
        self.dispatcher = integrations.Dispatcher(lambda: self.db.get("integrations", {}), __version__)
        self._enroll_hits = {}
        self._login_hits = {}
        self.servers = []

    # -------------------------------------------------------------- policy
    def policy(self):
        return dict(POLICY_DEFAULTS, **self.db.get("policy", {}))

    def agent_url(self):
        return f"https://{self.cfg['names'][0]}:{self.cfg['agent_port']}"

    # -------------------------------------------------------------- users
    def add_user(self, name, password, role="admin"):
        if not re.fullmatch(r"[A-Za-z0-9._@-]{2,64}", name or ""):
            raise ValueError("user name: 2-64 letters, digits or . _ @ -")
        if role not in ("admin", "viewer"):
            raise ValueError("role must be admin or viewer")
        problem = auth.password_problem(password, name)
        if problem:
            raise ValueError(f"password: {problem}")
        if self.db.one("SELECT 1 FROM users WHERE name=?", (name,)):
            raise ValueError("that user already exists")
        secret = auth.new_totp_secret()
        self.db.x("INSERT INTO users(name,pw_hash,totp_secret,role,created_at) VALUES (?,?,?,?,?)",
                  (name, auth.hash_password(password), secret, role, now_iso()))
        return secret, auth.otpauth_uri(secret, name)

    _DUMMY_HASH = auth.hash_password(secrets.token_hex(8))

    def step_up(self, name, code):
        """Re-check the user's authenticator code before a sensitive change (one use per code)."""
        u = self.db.one("SELECT totp_secret, totp_last FROM users WHERE name=?", (name,))
        counter = auth.check_totp(u["totp_secret"], code, u["totp_last"]) if u else 0
        if counter:
            self.db.x("UPDATE users SET totp_last=? WHERE name=?", (counter, name))
        return bool(counter)

    def login(self, name, password, code, ip):
        """Returns (session token, csrf) or raises PermissionError with a message safe to show."""
        now = time.time()
        hits = [t for t in self._login_hits.get(ip, []) if now - t < 600]
        if len(hits) >= 20:
            raise PermissionError("Too many failed sign-ins from your address. Try again in 10 minutes.")
        u = self.db.one("SELECT * FROM users WHERE name=?", (name or "",))
        ok_pw = auth.check_password(password or "", u["pw_hash"] if u else self._DUMMY_HASH)
        if u and u["locked_until"] > now:
            self.db.audit(name, ip, "login_locked")
            raise PermissionError("This account is locked after repeated failures. Try again later.")
        counter = auth.check_totp(u["totp_secret"], code, u["totp_last"]) if (u and ok_pw) else 0
        if not (u and ok_pw and counter):
            hits.append(now)
            self._login_hits[ip] = hits
            if u:
                failed = u["failed"] + 1
                self.db.x("UPDATE users SET failed=?, locked_until=? WHERE name=?",
                          (failed, now + 900 if failed >= 5 else 0, name))
            self.db.audit(name, ip, "login_failed")
            raise PermissionError("Wrong user name, password or code.")
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        self.db.x("UPDATE users SET failed=0, locked_until=0, totp_last=?, last_login=? WHERE name=?",
                  (counter, now_iso(), name))
        self.db.x("INSERT INTO sessions VALUES (?,?,?,?,?,?)", (auth.token_hash(token), name, csrf, now, now, ip))
        self.db.audit(name, ip, "login")
        return token, csrf

    def session(self, token):
        if not token:
            return None
        s = self.db.one("SELECT s.*, u.role FROM sessions s JOIN users u ON u.name=s.user WHERE s.hash=?",
                        (auth.token_hash(token),))
        now = time.time()
        if not s:
            return None
        if now - s["last_seen"] > self.cfg["session_idle_minutes"] * 60 or \
                now - s["created"] > self.cfg["session_max_hours"] * 3600:
            self.db.x("DELETE FROM sessions WHERE hash=?", (s["hash"],))
            return None
        if now - s["last_seen"] > 30:
            self.db.x("UPDATE sessions SET last_seen=? WHERE hash=?", (now, s["hash"]))
        return s

    # -------------------------------------------------------------- enrolment
    def new_enroll_token(self, user, hours=24, uses=1, note=""):
        hours = max(1, min(int(hours), 24 * 30))
        uses = max(1, min(int(uses), 1000))
        secret = secrets.token_urlsafe(24)
        exp = (datetime.now(timezone.utc) + timedelta(hours=hours)).replace(microsecond=0).isoformat()
        self.db.x("INSERT INTO enroll_tokens VALUES (?,?,?,?,?,?)",
                  (auth.token_hash(secret), user, now_iso(), exp, uses, note[:200]))
        return pki.pack_token(self.agent_url(), secret, self.ca_fp), exp

    def enroll(self, body, ip):
        now = time.time()
        hits = [t for t in self._enroll_hits.get(ip, []) if now - t < 600]
        if len(hits) >= 30:
            raise PermissionError("too many enrolment attempts")
        hits.append(now)
        self._enroll_hits[ip] = hits
        h = auth.token_hash(str(body.get("token", "")))
        with self.db.lock:
            t = self.db.one("SELECT * FROM enroll_tokens WHERE hash=?", (h,))
            if not t or t["uses_left"] < 1 or t["expires_at"] < now_iso():
                self.db.audit("-", ip, "enroll_refused", "invalid or expired token")
                raise PermissionError("enrolment token is invalid, used up or expired; create a new one in the console")
            agent_id = uuid.uuid4().hex
            cert = pki.sign_agent_csr(self.ca_key, self.ca_cert, body.get("csr", ""), agent_id)
            self.db.x("UPDATE enroll_tokens SET uses_left=uses_left-1 WHERE hash=?", (h,))
        host = str(body.get("hostname", ""))[:128]
        self.db.x("INSERT INTO agents(id,hostname,os,os_detail,version,addr,enrolled_at,last_seen,cert_serial,cert_expires)"
                  " VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (agent_id, host, str(body.get("os", ""))[:32], str(body.get("os_detail", ""))[:200],
                   str(body.get("version", ""))[:32], ip, now_iso(), now_iso(), pki.serial_hex(cert),
                   pki.expires(cert).isoformat()))
        self._edition(agent_id, body, ip)
        self.db.audit(t["created_by"], ip, "agent_enrolled", f"{host} ({agent_id})")
        return {"agent_id": agent_id, "cert": pki.cert_pem(cert).decode(), "checkin_seconds": self.cfg["checkin_seconds"]}

    def _edition(self, agent_id, body, ip):
        """Record the agent's edition and, for a Pro agent, the Standard agent on the same machine.

        The link is only accepted when that Standard agent is enrolled, not revoked, and last reported from
        the same address, so an agent cannot attach itself to another machine."""
        edition = "pro" if body.get("edition") == "pro" else "standard"
        sid, linked = body.get("standard_agent_id"), None
        if edition == "pro" and isinstance(sid, str) and UUID_RE.match(sid) and sid != agent_id:
            s = self.db.one("SELECT id, addr, revoked, edition FROM agents WHERE id=?", (sid,))
            if s and not s["revoked"] and s["edition"] != "pro" and s["addr"] == ip:
                linked = sid
        self.db.x("UPDATE agents SET edition=?, linked_to=? WHERE id=?", (edition, linked, agent_id))

    def agent_from_cert(self, peer):
        """Map a verified client certificate to an agent row; None if unknown / revoked / replaced."""
        if not peer:
            return None
        cn = next((v for rdn in peer.get("subject", ()) for k, v in rdn if k == "commonName"), None)
        if not cn or not UUID_RE.match(cn):
            return None
        a = self.db.one("SELECT * FROM agents WHERE id=?", (cn,))
        try:
            same = int(a["cert_serial"], 16) == int(str(peer.get("serialNumber", "")), 16) if a else False
        except ValueError:
            same = False
        if not a or a["revoked"] or not same:
            return None
        return a

    def renew(self, agent, body):
        cert = pki.sign_agent_csr(self.ca_key, self.ca_cert, body.get("csr", ""), agent["id"])
        self.db.x("UPDATE agents SET cert_serial=?, cert_expires=? WHERE id=?",
                  (pki.serial_hex(cert), pki.expires(cert).isoformat(), agent["id"]))
        return {"cert": pki.cert_pem(cert).decode()}

    # -------------------------------------------------------------- check-in
    def checkin(self, agent, body, ip):
        aid = agent["id"]
        fields = {"hostname": str(body.get("hostname", agent["hostname"]))[:128],
                  "os": str(body.get("os", agent["os"]))[:32], "os_detail": str(body.get("os_detail", ""))[:200],
                  "version": str(body.get("version", ""))[:32], "addr": ip, "last_seen": now_iso()}
        if isinstance(body.get("block_status"), dict):
            fields["block_status"] = json.dumps({str(k)[:45]: str(v)[:200] for k, v in
                                                 list(body["block_status"].items())[:5000]})
        if isinstance(body.get("blocks_rev"), int):
            fields["blocks_rev"] = body["blocks_rev"]
        if isinstance(body.get("isolation"), str):
            fields["isolation"] = body["isolation"][:300]
        if isinstance(body.get("allowlist"), dict):
            new_al = json.dumps(body["allowlist"], sort_keys=True)[:20000]
            if agent.get("allowlist") and agent["allowlist"] != new_al:
                self._allowlist_changed_alert(agent, json.loads(agent["allowlist"]), body["allowlist"])
            fields["allowlist"] = new_al
        rep = body.get("hardening")
        if isinstance(rep, dict) and isinstance(rep.get("checks"), list):
            fields["hardening"] = json.dumps(rep)[:2_000_000]
            fields["hardening_at"] = str(rep.get("generated", now_iso()))[:40]
        self.db.x(f"UPDATE agents SET {', '.join(k + '=?' for k in fields)}, offline_alerted=0 WHERE id=?",
                  (*fields.values(), aid))
        if "edition" in body or agent.get("edition") == "pro":
            self._edition(aid, body, ip)
        accepted = self.ingest(aid, fields["hostname"], body.get("alerts") or [])
        resp = {"checkin_seconds": self.cfg["checkin_seconds"], "accepted": accepted,
                "isolate": bool(agent.get("isolate")), "console_port": self.cfg["agent_port"],
                "blocks_rev": int(self.db.get("blocks_rev", 0)), "threat_version": self.db.get("threat_version", "")}
        if body.get("blocks_rev") != resp["blocks_rev"]:
            agent_ips = {r["addr"] for r in self.db.q("SELECT addr FROM agents WHERE revoked=0")}
            resp["blocks"] = [{"ip": b["ip"], "reason": b["reason"], "lan": is_internal(b["ip"]),
                               "agent": b["ip"] in agent_ips} for b in self.active_blocks()]
        if body.get("threat_version") != resp["threat_version"]:
            resp["threat_ips"] = feeds.all_entries(self.db)
        exp = datetime.fromisoformat(agent["cert_expires"])
        resp["renew"] = exp - datetime.now(timezone.utc) < timedelta(days=30)
        return resp

    def console_alert(self, agent_id, hostname, rule, severity, title, detail, mitre="", ip=None, user=None):
        """An alert raised by the console itself (shown with the machine, sent to integrations)."""
        r = {"agent_id": agent_id, "local_id": None, "ts": now_iso(), "received": now_iso(), "rule": rule,
             "severity": severity, "ip": ip, "user": user, "title": title, "detail": detail, "mitre": mitre,
             "source": "console", "evidence": ""}
        self.db.x("INSERT INTO alerts(agent_id,local_id,ts,received,rule,severity,ip,user,title,detail,mitre,source,"
                  "evidence) VALUES (:agent_id,:local_id,:ts,:received,:rule,:severity,:ip,:user,:title,:detail,"
                  ":mitre,:source,:evidence)", r)
        self.dispatcher.submit(dict(r, hostname=hostname))

    def _allowlist_changed_alert(self, agent, old, new):
        o, n = set(old.get("allowlist", [])), set(new.get("allowlist", []))
        parts = [f"added {', '.join(sorted(n - o))}" if n - o else "", f"removed {', '.join(sorted(o - n))}" if o - n else ""]
        if old.get("allow_blocking_private_ips") != new.get("allow_blocking_private_ips"):
            parts.append(f"allow_blocking_private_ips {old.get('allow_blocking_private_ips')} -> "
                         f"{new.get('allow_blocking_private_ips')}")
        self.console_alert(agent["id"], agent["hostname"], "allowlist_changed", "high",
                           f"Allowlist changed on {agent['hostname']}",
                           "The never-block list in this machine's settings file changed: "
                           + "; ".join(p for p in parts if p) + ". Attackers add their own address so they are "
                           "never blocked. Confirm an administrator made this change.", "T1562.004")

    def set_isolation(self, agent_id, on, user, addr="-"):
        a = self.db.one("SELECT id, hostname, revoked FROM agents WHERE id=?", (agent_id,))
        if not a or a["revoked"]:
            raise ValueError("no such machine")
        self.db.x("UPDATE agents SET isolate=?, isolation=? WHERE id=?",
                  (1 if on else 0, "isolating..." if on else "releasing...", agent_id))
        self.db.audit(user, addr, "machine_isolated" if on else "machine_released", f"{a['hostname']} ({agent_id})")
        self.console_alert(agent_id, a["hostname"], "machine_isolated" if on else "machine_released",
                           "high" if on else "medium",
                           f"{a['hostname']} {'isolated from the network' if on else 'released from isolation'} by {user}",
                           ("Only its link to the console stays open until it is released." if on else
                            "Normal network access is restored."), "M1030 Network Segmentation")

    def ingest(self, aid, hostname, alerts):
        """Store alerts from an agent (idempotent on retry); notify, correlate and auto-block. Returns the
        highest local id stored so the agent can move its cursor."""
        rows, newest = [], 0
        for a in alerts[:MAX_ALERTS_PER_CHECKIN]:
            if not isinstance(a, dict) or a.get("severity") not in SEV_ORDER:
                continue
            lid = int(a.get("id", 0))
            newest = max(newest, lid)
            rows.append({"agent_id": aid, "local_id": lid, "ts": str(a.get("ts", ""))[:40], "received": now_iso(),
                         **{k: (str(a[k])[:4000] if a.get(k) is not None else None)
                            for k in ("rule", "severity", "ip", "user", "title", "detail", "mitre", "source", "evidence")}})
        new = []
        with self.db.lock:
            self.db.x("BEGIN")
            try:
                for r in rows:
                    cur = self.db.x("INSERT OR IGNORE INTO alerts(agent_id,local_id,ts,received,rule,severity,ip,user,"
                                    "title,detail,mitre,source,evidence) VALUES (:agent_id,:local_id,:ts,:received,:rule,"
                                    ":severity,:ip,:user,:title,:detail,:mitre,:source,:evidence)", r)
                    if cur.rowcount:
                        new.append(r)
                self.db.x("COMMIT")
            except Exception:
                self.db.x("ROLLBACK")
                raise
        pol = self.policy()
        for r in new:
            self.dispatcher.submit(dict(r, hostname=hostname))
            sev = SEV_ORDER[r["severity"]]
            limit = pol["auto_block_lan_min_severity"] if is_internal(r["ip"]) else pol["auto_block_min_severity"]
            if r["ip"] and limit in SEV_ORDER and sev >= SEV_ORDER[limit]:
                self.add_block(r["ip"], f"auto: {r['title']} on {hostname}", "auto", pol["auto_block_hours"])
                self.contain_internal(r["ip"], r["title"])
        self.correlate({r["ip"] for r in new if r["ip"] and SEV_ORDER[r["severity"]] >= 2}, pol)
        return newest

    def correlate(self, ips, pol):
        """One attacker hitting several of your machines is a campaign: raise a console alert and block it."""
        since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
        for ip in ips:
            hosts = self.db.q("SELECT DISTINCT a.agent_id, g.hostname FROM alerts a JOIN agents g ON g.id=a.agent_id "
                              "WHERE a.ip=? AND a.received>=? AND a.severity IN ('medium','high','critical')", (ip, since))
            if len(hosts) < 2:
                continue
            if self.db.one("SELECT 1 FROM alerts WHERE agent_id='console' AND rule='multi_machine' AND ip=? AND received>=?",
                           (ip, since)):
                continue
            names = ", ".join(sorted(h["hostname"] for h in hosts)[:10])
            inside = is_internal(ip)
            a = {"agent_id": "console", "local_id": None, "ts": now_iso(), "received": now_iso(),
                 "rule": "multi_machine", "severity": "critical" if inside else "high", "ip": ip, "user": None,
                 "title": (f"Device {ip} inside your network is attacking {len(hosts)} of your machines" if inside
                           else f"{ip} is attacking {len(hosts)} of your machines"),
                 "detail": f"The same address raised alerts on {names} in the last 24 hours." +
                           (" This looks like lateral movement from a compromised device: block it (done automatically "
                            "if allowed) and isolate that device if it runs AttackGuard." if inside else ""),
                 "mitre": "TA0008 Lateral Movement" if inside else "TA0043", "source": "console correlation",
                 "evidence": ""}
            self.db.x("INSERT INTO alerts(agent_id,local_id,ts,received,rule,severity,ip,user,title,detail,mitre,source,"
                      "evidence) VALUES (:agent_id,:local_id,:ts,:received,:rule,:severity,:ip,:user,:title,:detail,"
                      ":mitre,:source,:evidence)", a)
            self.dispatcher.submit(dict(a, hostname="several machines"))
            if pol["auto_block_multi_machine"] and (not inside or pol["auto_block_lan_min_severity"] != "off"):
                self.add_block(ip, f"auto: attacked {len(hosts)} machines", "auto", pol["auto_block_hours"])
                if inside:
                    self.contain_internal(ip, f"attacked {len(hosts)} machines")

    # -------------------------------------------------------------- shared blocks
    def active_blocks(self):
        return self.db.q("SELECT * FROM blocks WHERE expires_at IS NULL OR expires_at > ? ORDER BY created_at DESC",
                         (now_iso(),))

    def protected(self, requester=None):
        """Addresses that are never blocked: the protected list, the console's own addresses, and the admin
        who is asking (so nobody can lock themselves out)."""
        out = list(self.policy()["allowlist"])
        for n in self.cfg["names"]:
            try:
                out.append(str(ipaddress.ip_address(n)))
            except ValueError:
                try:
                    out += [i[4][0] for i in socket.getaddrinfo(n, None)]
                except OSError:
                    pass
        if requester:
            out.append(requester)
        return out

    def contain_internal(self, ip, reason):
        """An internal attacker that is one of our own machines: isolate it (it keeps only its console link)."""
        if not (is_internal(ip) and self.policy()["auto_isolate"]):
            return
        for a in self.db.q("SELECT id FROM agents WHERE addr=? AND revoked=0 AND isolate=0", (ip,)):
            self.set_isolation(a["id"], True, "auto")
            self.db.audit("auto", "-", "auto_isolate", f"{ip}: {reason}")

    def add_block(self, ip, reason, user, hours=0, requester=None):
        """Block an address on every machine. Returns False when refused (protected, local-only, LAN blocking off,
        or already blocked)."""
        try:
            ip = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            raise ValueError("not an IP address")
        if not _ip_ok_to_block(ip, self.protected(requester), self.policy()["block_lan"]):
            return False
        exp = (datetime.now(timezone.utc) + timedelta(hours=float(hours))).replace(microsecond=0).isoformat() \
            if hours and float(hours) > 0 else None
        with self.db.lock:
            if self.db.one("SELECT 1 FROM blocks WHERE ip=? AND (expires_at IS NULL OR expires_at > ?)", (ip, now_iso())):
                return False
            self.db.x("INSERT OR REPLACE INTO blocks VALUES (?,?,?,?,?)", (ip, reason[:300], user, now_iso(), exp))
            self.db.bump("blocks_rev")
        self.db.audit(user, "-", "block_add", f"{ip}: {reason}")
        return True

    def remove_block(self, ip, user, addr="-"):
        with self.db.lock:
            n = self.db.x("DELETE FROM blocks WHERE ip=?", (ip,)).rowcount
            if n:
                self.db.bump("blocks_rev")
        if n:
            self.db.audit(user, addr, "block_remove", ip)
        return bool(n)

    # -------------------------------------------------------------- housekeeping
    def maintain(self):
        now = now_iso()
        t = time.time()
        for hits in (self._login_hits, self._enroll_hits):  # forget old rate-limit entries
            for k in [k for k, v in hits.items() if not v or t - v[-1] > 600]:
                hits.pop(k, None)
        with self.db.lock:
            if self.db.x("DELETE FROM blocks WHERE expires_at IS NOT NULL AND expires_at <= ?", (now,)).rowcount:
                self.db.bump("blocks_rev")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=self.cfg["retention_days"])).isoformat()
        self.db.x("DELETE FROM alerts WHERE received < ?", (cutoff,))
        self.db.x("DELETE FROM sessions WHERE last_seen < ?", (time.time() - self.cfg["session_max_hours"] * 3600,))
        self.db.x("DELETE FROM enroll_tokens WHERE expires_at < ? OR uses_left < 1", (now,))
        # a machine that stops reporting may have been switched off - or an attacker stopped AttackGuard
        late = (datetime.now(timezone.utc) - timedelta(seconds=max(600, 5 * self.cfg["checkin_seconds"]))).isoformat()
        for a in self.db.q("SELECT * FROM agents WHERE revoked=0 AND offline_alerted=0 AND last_seen < ?", (late,)):
            self.db.x("UPDATE agents SET offline_alerted=1 WHERE id=?", (a["id"],))
            r = {"agent_id": a["id"], "local_id": None, "ts": now, "received": now, "rule": "agent_offline",
                 "severity": "medium", "ip": None, "user": None, "title": f"{a['hostname']} stopped reporting",
                 "detail": f"No check-in since {a['last_seen']} UTC. Check the machine is on and the AttackGuard "
                           "service is running: attackers often stop security tools.",
                 "mitre": "T1562.001", "source": "console", "evidence": ""}
            self.db.x("INSERT INTO alerts(agent_id,local_id,ts,received,rule,severity,ip,user,title,detail,mitre,source,"
                      "evidence) VALUES (:agent_id,:local_id,:ts,:received,:rule,:severity,:ip,:user,:title,:detail,"
                      ":mitre,:source,:evidence)", r)
            self.dispatcher.submit(dict(r, hostname=a["hostname"]))

    # -------------------------------------------------------------- read models for the web console
    def agent_rows(self):
        late = (datetime.now(timezone.utc) - timedelta(seconds=max(180, 3 * self.cfg["checkin_seconds"]))).isoformat()
        open_counts = {r["agent_id"]: r for r in self.db.q(
            "SELECT agent_id, SUM(severity='critical') c, SUM(severity='high') h, COUNT(*) n FROM alerts "
            "WHERE status='new' GROUP BY agent_id")}
        rev = int(self.db.get("blocks_rev", 0))
        out = []
        for a in self.db.q("SELECT id,hostname,os,os_detail,version,addr,enrolled_at,last_seen,cert_expires,revoked,"
                           "hardening_at,blocks_rev,block_status,isolate,isolation,edition,linked_to,json_extract(hardening,'$.maturity') m FROM agents "
                           "ORDER BY hostname"):
            m = json.loads(a.pop("m") or "null")
            bs = json.loads(a.pop("block_status") or "{}")
            oc = open_counts.get(a["id"], {})
            a.update(status="revoked" if a["revoked"] else ("online" if a["last_seen"] >= late else "offline"),
                     maturity={k: v["level"] for k, v in m.items()} if m else None,
                     open_alerts=oc.get("n", 0), open_critical=oc.get("c", 0), open_high=oc.get("h", 0),
                     blocks_synced=a["blocks_rev"] == rev, isolate=bool(a["isolate"]),
                     block_errors=sum(1 for v in bs.values() if v not in ("ok", "suggested")))
            out.append(a)
        # A Pro agent linked to a Standard agent is part of that machine: list it under it, not as another machine.
        by_id = {a["id"]: a for a in out}
        for a in out:
            a["edition"] = a.get("edition") or "standard"
            a["pro"] = None
            a["part_of"] = a["linked_to"] if a["linked_to"] in by_id else None
        for a in out:
            if a["part_of"]:
                by_id[a["part_of"]]["pro"] = {"id": a["id"], "status": a["status"], "version": a["version"],
                                              "open_alerts": a["open_alerts"], "isolate": a["isolate"]}
        return out

    def overview(self):
        agents = self.agent_rows()
        day = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
        week = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
        sev24 = {r["severity"]: r["n"] for r in self.db.q(
            "SELECT severity, COUNT(*) n FROM alerts WHERE received>=? GROUP BY severity", (day,))}
        open_ = {r["severity"]: r["n"] for r in self.db.q(
            "SELECT severity, COUNT(*) n FROM alerts WHERE status='new' GROUP BY severity")}
        top = self.db.q("SELECT ip, COUNT(*) n, COUNT(DISTINCT agent_id) machines, MAX(severity='critical') crit, "
                        "MAX(received) last FROM alerts WHERE ip IS NOT NULL AND ip<>'' AND received>=? "
                        "GROUP BY ip ORDER BY machines DESC, n DESC LIMIT 10", (week,))
        blocked = {b["ip"] for b in self.active_blocks()}
        for t in top:
            t["blocked"] = t["ip"] in blocked
        from ..harden.model import E8
        e8 = []
        hosts = [a for a in agents if a["maturity"] and a["status"] != "revoked"]
        for key, name in E8:
            levels = [a["maturity"].get(key) for a in hosts if a["maturity"].get(key) is not None]
            e8.append({"key": key, "name": name, "machines": len(levels),
                       "min": min(levels) if levels else None,
                       "by_level": [sum(1 for l in levels if l == i) for i in range(4)]})
        daily = self.db.q("SELECT substr(received,1,10) d, severity, COUNT(*) n FROM alerts WHERE received>=? "
                          "GROUP BY d, severity ORDER BY d", ((datetime.now(timezone.utc) - timedelta(days=14)).isoformat(),))
        machines = [a for a in agents if not a["part_of"]]
        return {"agents": {s: sum(1 for a in machines if a["status"] == s) for s in ("online", "offline", "revoked")},
                "alerts_24h": sev24, "open": open_, "top_ips": top, "e8": e8, "daily": daily,
                "blocks": len(blocked), "threat_entries": len(feeds.all_entries(self.db)),
                "worst": sorted([a for a in agents if a["status"] != "revoked"],
                                key=lambda a: (-a["open_critical"], -a["open_high"], -a["open_alerts"]))[:5]}

    # -------------------------------------------------------------- run
    def _tls_context(self, agent):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.options |= ssl.OP_NO_COMPRESSION
        if agent or not self.cfg.get("admin_cert"):
            ctx.load_cert_chain(os.path.join(self.dir, "server.crt"), os.path.join(self.dir, "server.key"))
        else:
            ctx.load_cert_chain(self.cfg["admin_cert"], self.cfg["admin_key"])
        if agent:
            ctx.verify_mode = ssl.CERT_OPTIONAL      # enrolment has no certificate yet; every other call requires one
            ctx.load_verify_locations(cadata=self.ca_pem.decode())
        return ctx

    def serve(self, background=False):
        a = _TLSServer((self.cfg["agent_host"], self.cfg["agent_port"]), AgentHandler, self._tls_context(True), self)
        b = _TLSServer((self.cfg["admin_host"], self.cfg["admin_port"]), AdminHandler, self._tls_context(False), self)
        self.servers = [a, b]
        feeds.start_updater(self.db, self.cfg["feed_refresh_hours"])

        def housekeeping():
            while True:
                time.sleep(60)
                try:
                    self.maintain()
                except Exception as e:
                    print(f"[console] housekeeping: {e}", file=sys.stderr)
        threading.Thread(target=housekeeping, daemon=True, name="housekeeping").start()
        threading.Thread(target=a.serve_forever, daemon=True, name="agent-api").start()
        print(f"AttackGuard Console {__version__}\n  agents connect to  {self.agent_url()}\n"
              f"  web console        https://{self.cfg['names'][0]}:{self.cfg['admin_port']}/")
        if background:
            threading.Thread(target=b.serve_forever, daemon=True, name="admin").start()
            return self
        try:
            b.serve_forever()
        except KeyboardInterrupt:
            print("stopped")

    def shutdown(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()


class _TLSServer(ThreadingHTTPServer):
    """TLS handshake happens on the request thread, so one slow client cannot hold up everyone else."""
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, addr, handler, ctx, console):
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        self.ctx, self.console = ctx, console
        super().__init__(addr, handler)

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(30)
            request = self.ctx.wrap_socket(request, server_side=True)
        except (OSError, ssl.SSLError):
            self.shutdown_request(request)
            return
        super().process_request_thread(request, client_address)

    def handle_error(self, request, client_address):
        e = sys.exc_info()[1]
        if isinstance(e, (ConnectionError, TimeoutError, ssl.SSLError, socket.timeout)):
            return  # clients closing kept-alive connections, scanners, timeouts: not worth a traceback
        print(f"[console] error handling request from {client_address[0]}: {e!r}", file=sys.stderr)


class _Base(BaseHTTPRequestHandler):
    server_version = "AttackGuard"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def c(self) -> Console:
        return self.server.console

    def log_message(self, *a):
        pass

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise ValueError("request too large")
        data = self.rfile.read(n) if n else b""
        if self.headers.get("Content-Encoding") == "gzip":
            data = gzip.GzipFile(fileobj=__import__("io").BytesIO(data)).read(MAX_BODY * 8 + 1)
            if len(data) > MAX_BODY * 8:
                raise ValueError("request too large")
        return json.loads(data or b"{}")

    def _send(self, code, body, ctype="application/json", headers=None):
        if not isinstance(body, (bytes, str)):
            body = json.dumps(body)
        data = body.encode() if isinstance(body, str) else body
        if len(data) > 2048 and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            data = gzip.compress(data, 5)
            headers = dict(headers or {}, **{"Content-Encoding": "gzip"})
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


class AgentHandler(_Base):
    def do_GET(self):
        if self.path == "/api/v1/ca":
            return self._send(200, self.c.ca_pem, "application/x-pem-file")
        if self.path == "/api/v1/health":
            return self._send(200, {"ok": True})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        ip = self.client_address[0]
        try:
            body = self._body()
            if self.path == "/api/v1/enroll":
                return self._send(200, self.c.enroll(body, ip))
            agent = self.c.agent_from_cert(self.connection.getpeercert())
            if not agent:
                return self._send(401, {"error": "unknown, revoked or replaced agent certificate; enrol again"})
            if self.path == "/api/v1/checkin":
                return self._send(200, self.c.checkin(agent, body, ip))
            if self.path == "/api/v1/renew":
                return self._send(200, self.c.renew(agent, body))
            self._send(404, {"error": "not found"})
        except PermissionError as e:
            self._send(403, {"error": str(e)})
        except (ValueError, KeyError, TypeError) as e:
            self._send(400, {"error": str(e)[:200]})


SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
}
COOKIE = "__Host-ag_console"


class AdminHandler(_Base):
    def _send(self, code, body, ctype="application/json", headers=None):
        super()._send(code, body, ctype, dict(SECURITY_HEADERS, **(headers or {})))

    def _allowed(self):
        try:
            a = ipaddress.ip_address(self.client_address[0])
            if a.version == 6 and a.ipv4_mapped:
                a = a.ipv4_mapped
        except ValueError:
            return False
        if any(a in n for n in self.c.admin_allow):
            return True
        self.send_error(403)
        return False

    def _session(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return self.c.session(v)
        return None

    def do_GET(self):
        if not self._allowed():
            return
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)
        if p in ("/", "/index.html"):
            return self._send(200, ui.PAGE, "text/html; charset=utf-8")
        if p == "/app.js":
            return self._send(200, ui.JS, "text/javascript; charset=utf-8")
        if p == "/app.css":
            return self._send(200, ui.CSS, "text/css; charset=utf-8")
        if p == "/ca.crt":
            return self._send(200, self.c.ca_pem, "application/x-x509-ca-cert",
                              {"Content-Disposition": 'attachment; filename="attackguard-console-ca.crt"'})
        s = self._session()
        if not s:
            return self._send(401, {"error": "sign in"})
        c, db = self.c, self.c.db
        if p == "/api/me":
            return self._send(200, {"user": s["user"], "role": s["role"], "csrf": s["csrf"], "version": __version__})
        if p == "/api/overview":
            return self._send(200, c.overview())
        if p == "/api/agents":
            return self._send(200, c.agent_rows())
        m = re.fullmatch(r"/api/agents/([0-9a-f]{32})(/report)?", p)
        if m:
            a = db.one("SELECT * FROM agents WHERE id=?", (m.group(1),))
            if not a:
                return self._send(404, {"error": "no such machine"})
            rep = json.loads(a.pop("hardening") or "null")
            if m.group(2):
                if not rep:
                    return self._send(404, "No hardening report from this machine yet.", "text/plain")
                from ..harden.report import html_report
                return self._send(200, html_report(rep), "text/html; charset=utf-8",
                                  {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                                              "img-src data:; frame-ancestors 'none'"})
            a["hardening"] = rep
            a["recent_alerts"] = db.q("SELECT * FROM alerts WHERE agent_id=? ORDER BY received DESC, id DESC LIMIT 50",
                                      (a["id"],))
            a["block_status"] = json.loads(a["block_status"] or "{}")
            row = next((r for r in c.agent_rows() if r["id"] == a["id"]), {})
            a["pro"], a["part_of"] = row.get("pro"), row.get("part_of")
            if a["part_of"]:
                a["part_of_name"] = (db.one("SELECT hostname FROM agents WHERE id=?", (a["part_of"],)) or {}).get("hostname")
            return self._send(200, a)
        if p == "/api/alerts":
            where, args = ["1=1"], []
            if q.get("severity"):
                where.append("a.severity=?"); args.append(q["severity"][0])
            if q.get("agent"):
                where.append("a.agent_id=?"); args.append(q["agent"][0])
            if not q.get("all"):
                where.append("a.status='new'")
            if q.get("q"):
                like = f"%{q['q'][0]}%"
                where.append("(a.ip LIKE ? OR a.user LIKE ? OR a.title LIKE ? OR a.detail LIKE ? OR g.hostname LIKE ?)")
                args += [like] * 5
            limit = min(int((q.get("limit") or ["300"])[0]), 2000)
            return self._send(200, db.q(
                "SELECT a.*, COALESCE(g.hostname, CASE a.agent_id WHEN 'console' THEN '(console)' END) hostname "
                f"FROM alerts a LEFT JOIN agents g ON g.id=a.agent_id WHERE {' AND '.join(where)} "
                "ORDER BY a.ts DESC, a.id DESC LIMIT ?", (*args, limit)))
        if p == "/api/blocks":
            return self._send(200, {"blocks": c.active_blocks(), "rev": int(db.get("blocks_rev", 0))})
        if p == "/api/settings":
            return self._send(200, {"integrations": integrations.masked(integrations.merged(db.get("integrations", {}))),
                                    "integration_errors": c.dispatcher.last_error,
                                    "policy": c.policy(), "feeds": feeds.feed_settings(db),
                                    "manual_threat_ips": db.get("manual_threat_ips", []),
                                    "agent_url": c.agent_url(), "ca_fingerprint": c.ca_fp,
                                    "tokens": db.q("SELECT created_by,created_at,expires_at,uses_left,note FROM enroll_tokens "
                                                   "WHERE uses_left>0 AND expires_at>? ORDER BY created_at DESC", (now_iso(),))})
        if p == "/api/users":
            return self._send(200, db.q("SELECT name,role,created_at,last_login,locked_until>? locked FROM users "
                                        "ORDER BY name", (time.time(),)))
        if p == "/api/audit":
            return self._send(200, db.q("SELECT * FROM audit ORDER BY id DESC LIMIT 500"))
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._allowed():
            return
        ip = self.client_address[0]
        p = urlparse(self.path).path
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host"):
            return self._send(403, {"error": "cross-site request refused"})
        try:
            body = self._body()
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        c, db = self.c, self.c.db
        if p == "/api/login":
            try:
                tok, csrf = c.login(str(body.get("user", "")), str(body.get("password", "")), str(body.get("code", "")), ip)
            except PermissionError as e:
                time.sleep(0.5)
                return self._send(403, {"error": str(e)})
            return self._send(200, {"csrf": csrf}, headers={
                "Set-Cookie": f"{COOKIE}={tok}; Secure; HttpOnly; SameSite=Strict; Path=/"})
        s = self._session()
        if not s:
            return self._send(401, {"error": "sign in"})
        if not secrets.compare_digest(self.headers.get("X-CSRF-Token", ""), s["csrf"]):
            return self._send(403, {"error": "missing or wrong CSRF token; reload the page"})
        user = s["user"]
        if p == "/api/logout":
            db.x("DELETE FROM sessions WHERE hash=?", (s["hash"],))
            db.audit(user, ip, "logout")
            return self._send(200, {"ok": True}, headers={"Set-Cookie": f"{COOKIE}=; Secure; HttpOnly; SameSite=Strict; "
                                                                        "Path=/; Max-Age=0"})
        m = re.fullmatch(r"/api/alerts/(\d+)/status", p)
        if m:  # viewers may triage alerts; every other change needs an admin
            st = body.get("status")
            if st not in ("new", "resolved", "false_positive"):
                return self._send(400, {"error": "bad status"})
            db.x("UPDATE alerts SET status=? WHERE id=?", (st, int(m.group(1))))
            db.audit(user, ip, "alert_status", f"{m.group(1)} -> {st}")
            return self._send(200, {"ok": True})
        if s["role"] != "admin":
            return self._send(403, {"error": "admins only"})
        try:
            return self._admin_post(p, body, user, ip)
        except ValueError as e:
            return self._send(400, {"error": str(e)})

    def _admin_post(self, p, body, user, ip):
        c, db = self.c, self.c.db
        if p == "/api/alerts/bulk":
            ids = [int(i) for i in body.get("ids", [])][:5000]
            st = body.get("status")
            if st not in ("new", "resolved", "false_positive"):
                raise ValueError("bad status")
            db.many("UPDATE alerts SET status=? WHERE id=?", [(st, i) for i in ids])
            db.audit(user, ip, "alert_status_bulk", f"{len(ids)} -> {st}")
            return self._send(200, {"ok": True})
        if p == "/api/blocks":
            ok = c.add_block(body.get("ip", ""), str(body.get("reason") or "blocked from console")[:300], user,
                             body.get("hours") or 0, requester=ip)
            if not ok:
                raise ValueError("not blocked: the address is protected (protected list, the console, or your own "
                                 "computer), local-only, LAN blocking is off, or it is already blocked")
            return self._send(200, {"ok": True})
        m = re.fullmatch(r"/api/blocks/([0-9a-fA-F.:]+)/delete", p)
        if m:
            return self._send(200, {"ok": c.remove_block(m.group(1), user, ip)})
        m = re.fullmatch(r"/api/agents/([0-9a-f]{32})/isolate", p)
        if m:
            c.set_isolation(m.group(1), bool(body.get("on")), user, ip)
            return self._send(200, {"ok": True})
        m = re.fullmatch(r"/api/agents/([0-9a-f]{32})/revoke", p)
        if m:
            db.x("UPDATE agents SET revoked=1 WHERE id=?", (m.group(1),))
            db.audit(user, ip, "agent_revoked", m.group(1))
            return self._send(200, {"ok": True})
        m = re.fullmatch(r"/api/agents/([0-9a-f]{32})/delete", p)
        if m:
            db.x("DELETE FROM alerts WHERE agent_id=?", (m.group(1),))
            db.x("DELETE FROM agents WHERE id=? AND revoked=1", (m.group(1),))
            db.audit(user, ip, "agent_deleted", m.group(1))
            return self._send(200, {"ok": True})
        if p == "/api/enroll-tokens":
            tok, exp = c.new_enroll_token(user, body.get("hours", 24), body.get("uses", 1), str(body.get("note", "")))
            db.audit(user, ip, "enroll_token_created", f"uses={body.get('uses', 1)} expires={exp}")
            return self._send(200, {"token": tok, "expires": exp})
        if p == "/api/settings/integrations":
            db.put("integrations", integrations.apply_update(db.get("integrations", {}), body))
            db.audit(user, ip, "integrations_changed", ", ".join(k for k in body))
            return self._send(200, {"ok": True})
        if p == "/api/settings/test":
            ch = body.get("channel")
            if ch not in integrations.DEFAULTS:
                raise ValueError("unknown channel")
            err = c.dispatcher.test(ch)
            return self._send(200, {"ok": err is None, "error": err})
        if p == "/api/settings/policy":
            pol = c.policy()
            if "auto_block_min_severity" in body:
                if body["auto_block_min_severity"] not in list(SEV_ORDER) + ["off"]:
                    raise ValueError("bad severity")
                pol["auto_block_min_severity"] = body["auto_block_min_severity"]
            if "auto_isolate" in body:
                pol["auto_isolate"] = bool(body["auto_isolate"])
            if "auto_block_multi_machine" in body:
                pol["auto_block_multi_machine"] = bool(body["auto_block_multi_machine"])
            if "auto_block_hours" in body:
                pol["auto_block_hours"] = max(0, float(body["auto_block_hours"]))
            if "block_lan" in body:
                pol["block_lan"] = bool(body["block_lan"])
            if "auto_block_lan_min_severity" in body:
                if body["auto_block_lan_min_severity"] not in list(SEV_ORDER) + ["off"]:
                    raise ValueError("bad severity")
                pol["auto_block_lan_min_severity"] = body["auto_block_lan_min_severity"]
            if "allowlist" in body:
                al = body["allowlist"]
                al = [x.strip() for x in (al.replace(",", "\n").splitlines() if isinstance(al, str) else al) if x.strip()]
                for n in al:
                    ipaddress.ip_network(n, strict=False)
                old = set(pol["allowlist"])
                if set(al) != old:
                    # attackers add their own address to never-block lists: changing it needs a fresh MFA code
                    if not c.step_up(user, str(body.get("code", ""))):
                        return self._send(403, {"error": "enter a new code from your authenticator app to change the "
                                                         "protected list", "need_code": True})
                    added, removed = sorted(set(al) - old), sorted(old - set(al))
                    c.console_alert("console", "console", "allowlist_changed", "high",
                                    f"Protected list changed by {user}",
                                    f"Never-block list in the console: added {', '.join(added) or '-'}; removed "
                                    f"{', '.join(removed) or '-'}. Confirm this was planned.", "T1562.004", user=user)
                pol["allowlist"] = al
            db.put("policy", pol)
            db.audit(user, ip, "policy_changed", json.dumps(pol)[:500])
            return self._send(200, {"ok": True})
        if p == "/api/settings/feeds":
            saved = db.get("feeds", {})
            for k, v in (body.get("feeds") or {}).items():
                if k in feeds.BUILTIN:
                    saved[k] = {"enabled": bool(v.get("enabled"))}
                elif v.get("delete"):
                    saved.pop(k, None)
                else:
                    if not re.fullmatch(r"[a-z0-9_-]{1,32}", k) or not str(v.get("url", "")).startswith("https://"):
                        raise ValueError("custom feed: short lowercase id and an https:// URL")
                    saved[k] = {"name": str(v.get("name") or k)[:80], "url": v["url"], "enabled": bool(v.get("enabled", True))}
            db.put("feeds", saved)
            if "manual_threat_ips" in body:
                txt = body["manual_threat_ips"]
                db.put("manual_threat_ips", sorted(feeds.parse(txt if isinstance(txt, str) else "\n".join(txt))))
            db.audit(user, ip, "feeds_changed")
            threading.Thread(target=feeds.refresh, args=(db,), daemon=True).start()
            return self._send(200, {"ok": True})
        if p == "/api/users":
            secret, uri = c.add_user(str(body.get("name", "")), str(body.get("password", "")), body.get("role", "viewer"))
            db.audit(user, ip, "user_added", f"{body.get('name')} ({body.get('role', 'viewer')})")
            return self._send(200, {"totp_secret": secret, "otpauth": uri})
        m = re.fullmatch(r"/api/users/([A-Za-z0-9._@-]{2,64})/delete", p)
        if m:
            if m.group(1) == user:
                raise ValueError("you cannot delete yourself")
            db.x("DELETE FROM users WHERE name=?", (m.group(1),))
            db.x("DELETE FROM sessions WHERE user=?", (m.group(1),))
            db.audit(user, ip, "user_deleted", m.group(1))
            return self._send(200, {"ok": True})
        m = re.fullmatch(r"/api/users/([A-Za-z0-9._@-]{2,64})/unlock", p)
        if m:
            db.x("UPDATE users SET failed=0, locked_until=0 WHERE name=?", (m.group(1),))
            db.audit(user, ip, "user_unlocked", m.group(1))
            return self._send(200, {"ok": True})
        self._send(404, {"error": "not found"})
