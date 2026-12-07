"""Alert outputs: console, JSON-lines file, email (SMTP), webhook (Slack / Teams / generic)."""
from __future__ import annotations

import json
import os
import smtplib
import sys
import urllib.request
from email.message import EmailMessage

from .detectors import SEV_ORDER

COLORS = {"low": "\033[36m", "medium": "\033[33m", "high": "\033[31m", "critical": "\033[1;41;97m"}


def _fmt(a):
    ts = a["ts"].strftime("%Y-%m-%d %H:%M:%S") if hasattr(a["ts"], "strftime") else a["ts"]
    return f"[{ts} UTC] {a['severity'].upper():8} {a['title']} | {a['detail']}"


class Notifier:
    def __init__(self, cfg):
        self.cfg = cfg.get("alerts", {})
        self.min_push = SEV_ORDER[self.cfg.get("min_severity_to_send", "high")]
        self.jsonl = self.cfg.get("jsonl_file", "alerts.jsonl")
        self.quiet = False

    def send(self, a):
        if not self.quiet:
            tty = sys.stdout.isatty()
            c = COLORS.get(a["severity"], "") if tty else ""
            print(f"{c}{_fmt(a)}{chr(27) + '[0m' if tty else ''}")
        if self.jsonl:
            rec = dict(a, ts=a["ts"].isoformat() if hasattr(a["ts"], "isoformat") else a["ts"])
            with open(self.jsonl, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        if SEV_ORDER[a["severity"]] >= self.min_push:
            for fn in (self._email, self._webhook):
                try:
                    fn(a)
                except Exception as e:  # never let a broken notifier stop detection
                    print(f"[attackguard] could not send alert via {fn.__name__[1:]}: {e}", file=sys.stderr)

    def _email(self, a):
        e = self.cfg.get("email") or {}
        if not e.get("enabled"):
            return
        msg = EmailMessage()
        msg["Subject"] = f"[AttackGuard {a['severity'].upper()}] {a['title']}"
        msg["From"] = e["from"]
        msg["To"] = ", ".join(e["to"])
        msg.set_content(f"{_fmt(a)}\n\nRule: {a['rule']}  MITRE: {a.get('mitre')}\nSource: {a.get('source')}\n"
                        f"Evidence:\n{a.get('evidence')}\n")
        password = os.environ.get(e.get("password_env", "ATTACKGUARD_SMTP_PASSWORD"), "")
        with smtplib.SMTP(e["smtp_host"], e.get("smtp_port", 587), timeout=15) as s:
            if e.get("starttls", True):
                s.starttls()
            if e.get("username"):
                s.login(e["username"], password)
            s.send_message(msg)

    def _webhook(self, a):
        w = self.cfg.get("webhook") or {}
        if not w.get("enabled"):
            return
        url = os.environ.get(w.get("url_env", "ATTACKGUARD_WEBHOOK_URL"), w.get("url", ""))
        if not url:
            return
        body = json.dumps({"text": f"*AttackGuard {a['severity'].upper()}*: {a['title']}\n{a['detail']}"}).encode()
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10).read()
