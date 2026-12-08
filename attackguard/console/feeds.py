"""Threat-intelligence IP feeds. The console downloads them; agents get the merged list and raise a
"Known-bad IP" alert when one of these addresses touches the machine.

All feeds are off until an admin turns them on: check each provider's terms for your use first.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import sys
import threading
import time
import urllib.request

from .db import now_iso

BUILTIN = {
    "feodo": {"name": "abuse.ch Feodo Tracker (botnet command servers)",
              "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "terms": "https://abuse.ch/terms-of-use/"},
    "spamhaus_drop": {"name": "Spamhaus DROP (hijacked / criminal networks)",
                      "url": "https://www.spamhaus.org/drop/drop_v4.json", "terms": "https://www.spamhaus.org/drop/terms/"},
    "cins": {"name": "CINS Army (active attackers)", "url": "https://cinsscore.com/list/ci-badguys.txt",
             "terms": "https://cinsscore.com/"},
}
MAX_BYTES = 20 * 1024 * 1024
MAX_ENTRIES = 300000
TOKEN = re.compile(r"(?<![\w.:])((?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|[0-9a-fA-F:]*:[0-9a-fA-F:]+(?:/\d{1,3})?)(?![\w.:])")


def parse(text):
    """Pull IPs / CIDR ranges out of a plain, CSV or JSON-lines feed; drop private/reserved ranges."""
    out = set()
    for line in text.splitlines():
        line = line.split("#")[0].split(";")[0].strip()
        if not line:
            continue
        for tok in TOKEN.findall(line):
            try:
                n = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                continue
            if n.is_private or n.is_loopback or n.is_reserved or n.is_multicast or n.is_link_local \
                    or n.is_unspecified or n.prefixlen < (8 if n.version == 4 else 19):
                continue
            out.add(str(n.network_address) if n.num_addresses == 1 else str(n))
            if len(out) >= MAX_ENTRIES:
                return out
    return out


def fetch(url, timeout=30):
    if not url.startswith("https://"):
        raise ValueError("feeds must use https://")
    req = urllib.request.Request(url, headers={"User-Agent": "AttackGuard-Console"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("feed is larger than 20 MB")
    return data.decode("utf-8", "replace")


def feed_settings(db):
    saved = db.get("feeds", {})
    out = {}
    for k, v in BUILTIN.items():
        out[k] = dict(v, enabled=bool(saved.get(k, {}).get("enabled", False)), builtin=True)
    for k, v in saved.items():
        if k not in BUILTIN:
            out[k] = {"name": v.get("name", k), "url": v["url"], "enabled": bool(v.get("enabled", True)),
                      "terms": "", "builtin": False}
    for k, st in db.get("feed_status", {}).items():
        if k in out:
            out[k].update(st)
    return out


def recompute_version(db):
    rows = db.q("SELECT DISTINCT entry FROM threat_ips ORDER BY entry")
    manual = sorted(db.get("manual_threat_ips", []))
    h = hashlib.sha256("\n".join([r["entry"] for r in rows] + manual).encode()).hexdigest()[:16]
    db.put("threat_version", h)
    return h


def all_entries(db):
    s = {r["entry"] for r in db.q("SELECT DISTINCT entry FROM threat_ips")}
    s.update(db.get("manual_threat_ips", []))
    return sorted(s)


def refresh(db, getter=fetch, only=None):
    """Download enabled feeds now. Returns {feed: count or error}."""
    res = {}
    status = db.get("feed_status", {})
    feeds = feed_settings(db)
    for k, f in feeds.items():
        if only and k != only:
            continue
        if not f["enabled"]:
            db.x("DELETE FROM threat_ips WHERE feed=?", (k,))
            continue
        try:
            entries = parse(getter(f["url"]))
            db.x("DELETE FROM threat_ips WHERE feed=?", (k,))
            db.many("INSERT OR IGNORE INTO threat_ips VALUES (?,?)", [(e, k) for e in entries])
            status[k] = {"last_ok": now_iso(), "count": len(entries), "error": ""}
            res[k] = len(entries)
        except Exception as e:  # keep the previous copy of the feed
            status.setdefault(k, {})["error"] = f"{now_iso()} {e}"
            res[k] = str(e)
    for k in list(status):
        if k not in feeds:
            status.pop(k)
    db.put("feed_status", status)
    recompute_version(db)
    return res


def start_updater(db, hours=6):
    def loop():
        time.sleep(5)
        while True:
            try:
                refresh(db)
            except Exception as e:
                print(f"[console] feed update failed: {e}", file=sys.stderr)
            time.sleep(hours * 3600)
    threading.Thread(target=loop, daemon=True, name="feeds").start()
