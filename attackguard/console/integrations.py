"""Send console alerts to people and other tools: email, Slack, Microsoft Teams, generic webhook, and
syslog (CEF or JSON) for a SIEM such as Microsoft Sentinel, Splunk, Wazuh, Elastic or Graylog.

Sending happens on a background thread so agent check-ins never wait for a mail server.
"""
from __future__ import annotations

import json
import queue
import smtplib
import socket
import ssl
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage

from ..detectors import SEV_ORDER

DEFAULTS = {
    "email": {"enabled": False, "min_severity": "high", "smtp_host": "", "smtp_port": 587, "starttls": True,
              "username": "", "password": "", "from": "", "to": []},
    "slack": {"enabled": False, "min_severity": "high", "url": ""},
    "teams": {"enabled": False, "min_severity": "high", "url": ""},
    "webhook": {"enabled": False, "min_severity": "high", "url": ""},
    "syslog": {"enabled": False, "min_severity": "low", "host": "", "port": 514, "protocol": "udp",
               "format": "cef"},
}
SECRET_FIELDS = {"email": ["password"], "slack": ["url"], "teams": ["url"], "webhook": ["url"]}
CEF_SEV = {"low": 3, "medium": 5, "high": 8, "critical": 10}
MAX_PER_MINUTE = 30


def merged(saved):
    out = json.loads(json.dumps(DEFAULTS))
    for k, v in (saved or {}).items():
        if k in out and isinstance(v, dict):
            out[k].update({kk: vv for kk, vv in v.items() if kk in out[k]})
    return out


def masked(cfg):
    """Settings for the browser: secrets are never sent back, only whether they are set."""
    out = json.loads(json.dumps(cfg))
    for ch, fields in SECRET_FIELDS.items():
        for f in fields:
            out[ch][f] = "********" if out[ch].get(f) else ""
    return out


def apply_update(current, update):
    """Merge settings from the browser; '********' keeps the stored secret."""
    cur = merged(current)
    for ch, vals in (update or {}).items():
        if ch not in cur or not isinstance(vals, dict):
            continue
        for k, v in vals.items():
            if k not in cur[ch] or v == "********":
                continue
            if k == "to" and isinstance(v, str):
                v = [x.strip() for x in v.replace(";", ",").split(",") if x.strip()]
            if k in ("url",) and v and not str(v).startswith("https://"):
                raise ValueError(f"{ch}: the URL must start with https://")
            if k == "min_severity" and v not in SEV_ORDER:
                raise ValueError("bad severity")
            if k == "port":
                v = int(v)
            if k == "protocol" and v not in ("udp", "tcp", "tls"):
                raise ValueError("syslog protocol must be udp, tcp or tls")
            if k == "format" and v not in ("cef", "json"):
                raise ValueError("syslog format must be cef or json")
            cur[ch][k] = v
    return cur


def _line(a):
    return f"[{a.get('severity', '').upper()}] {a.get('hostname', '?')}: {a.get('title')}"


def _cef_escape(s, header=False):
    s = str(s or "").replace("\\", "\\\\").replace("\n", " ").replace("\r", " ")
    return s.replace("|", "\\|") if header else s.replace("=", "\\=")


def cef(a, version):
    ext = {"rt": a.get("ts", ""), "src": a.get("ip") or "", "suser": a.get("user") or "",
           "dhost": a.get("hostname", ""), "msg": a.get("detail", ""), "cs1Label": "mitre", "cs1": a.get("mitre", ""),
           "cs2Label": "logSource", "cs2": a.get("source", ""), "cs3Label": "agentId", "cs3": a.get("agent_id", "")}
    e = " ".join(f"{k}={_cef_escape(v)}" for k, v in ext.items() if v != "")
    return (f"CEF:0|AttackGuard|AttackGuard Console|{_cef_escape(version, True)}|{_cef_escape(a.get('rule'), True)}|"
            f"{_cef_escape(a.get('title'), True)}|{CEF_SEV.get(a.get('severity'), 5)}|{e}")


def syslog_frame(msg, hostname="attackguard-console", severity="high"):
    """RFC 5424 frame. Facility local4 (20); syslog level from alert severity."""
    lvl = {"low": 6, "medium": 5, "high": 4, "critical": 2}.get(severity, 5)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"<{20 * 8 + lvl}>1 {ts} {hostname} attackguard - - - {msg}"


def teams_payload(a):
    facts = [{"title": k, "value": str(v)} for k, v in (("Machine", a.get("hostname")), ("Severity", a.get("severity")),
             ("Attacker IP", a.get("ip")), ("Account", a.get("user")), ("MITRE", a.get("mitre"))) if v]
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
            "body": [{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True,
                      "text": f"AttackGuard: {a.get('title')}"},
                     {"type": "TextBlock", "wrap": True, "text": a.get("detail", "")},
                     {"type": "FactSet", "facts": facts}]}
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                 "contentUrl": None, "content": card}]}


class Dispatcher:
    def __init__(self, get_settings, version="", sender=None):
        self.get_settings = get_settings
        self.version = version
        self.q = queue.Queue(maxsize=10000)
        self.sent = {}           # channel -> list of send times (rate limit)
        self.dropped = {}
        self.last_error = {}
        self._send = sender or self._deliver
        self.thread = threading.Thread(target=self._run, daemon=True, name="integrations")
        self.thread.start()

    def submit(self, a):
        try:
            self.q.put_nowait(a)
        except queue.Full:
            pass

    def flush(self, timeout=10):
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:
            time.sleep(0.02)

    def _run(self):
        while True:
            a = self.q.get()
            try:
                self.dispatch(a)
            finally:
                self.q.task_done()

    def dispatch(self, a):
        s = merged(self.get_settings())
        for ch, c in s.items():
            if not c.get("enabled") or SEV_ORDER.get(a.get("severity"), 0) < SEV_ORDER[c.get("min_severity", "high")]:
                continue
            now = time.time()
            times = [t for t in self.sent.get(ch, []) if now - t < 60]
            if len(times) >= MAX_PER_MINUTE and ch != "syslog":   # do not flood people; SIEM gets everything
                self.dropped[ch] = self.dropped.get(ch, 0) + 1
                continue
            times.append(now)
            self.sent[ch] = times
            try:
                self._send(ch, c, a)
                self.last_error.pop(ch, None)
            except Exception as e:  # never let a broken integration affect the console
                self.last_error[ch] = f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M} {e}"
                print(f"[console] could not send to {ch}: {e}", file=sys.stderr)

    def test(self, ch):
        """Send a test message on one channel now; returns None or the error text."""
        c = merged(self.get_settings())[ch]
        a = {"severity": "low", "hostname": "test", "title": "Test message from AttackGuard Console",
             "detail": "If you can read this, alerts will reach you here.", "rule": "test",
             "ts": datetime.now(timezone.utc).isoformat()}
        try:
            self._send(ch, c, a)
            return None
        except Exception as e:
            return str(e)

    def _deliver(self, ch, c, a):
        if ch == "email":
            msg = EmailMessage()
            msg["Subject"] = f"[AttackGuard {a['severity'].upper()}] {a.get('hostname')}: {a['title']}"
            msg["From"] = c["from"]
            msg["To"] = ", ".join(c["to"])
            msg.set_content(f"{_line(a)}\n\n{a.get('detail', '')}\n\nAttacker IP: {a.get('ip') or '-'}\n"
                            f"Account: {a.get('user') or '-'}\nMITRE: {a.get('mitre') or '-'}\n"
                            f"Log source: {a.get('source') or '-'}\nTime (UTC): {a.get('ts')}\n\n"
                            f"Evidence:\n{a.get('evidence') or ''}\n")
            ctx = ssl.create_default_context()
            if int(c.get("smtp_port", 587)) == 465:
                s = smtplib.SMTP_SSL(c["smtp_host"], 465, timeout=15, context=ctx)
            else:
                s = smtplib.SMTP(c["smtp_host"], int(c.get("smtp_port", 587)), timeout=15)
                if c.get("starttls", True):
                    s.starttls(context=ctx)
            with s:
                if c.get("username"):
                    s.login(c["username"], c.get("password", ""))
                s.send_message(msg)
        elif ch in ("slack", "teams", "webhook"):
            if ch == "slack":
                body = {"text": f"*AttackGuard {a['severity'].upper()}* on *{a.get('hostname')}*: {a['title']}\n"
                                f"{a.get('detail', '')}" + (f"\nAttacker IP: `{a['ip']}`" if a.get("ip") else "")}
            elif ch == "teams":
                body = teams_payload(a)
            else:
                body = {"source": "attackguard-console", "alert": a}
            req = urllib.request.Request(c["url"], data=json.dumps(body).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).read()
        elif ch == "syslog":
            text = cef(a, self.version) if c.get("format", "cef") == "cef" else json.dumps(a)
            frame = syslog_frame(text, severity=a.get("severity")).encode()
            proto, host, port = c.get("protocol", "udp"), c["host"], int(c.get("port", 514))
            if proto == "udp":
                with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(frame[:8000], (host, port))
            else:
                raw = socket.create_connection((host, port), timeout=10)
                sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host) if proto == "tls" else raw
                with sock:  # RFC 6587 octet counting
                    sock.sendall(str(len(frame)).encode() + b" " + frame)
