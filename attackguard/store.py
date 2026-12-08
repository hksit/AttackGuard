"""SQLite storage for alerts, log read positions and file-integrity baselines."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT, rule TEXT, severity TEXT, ip TEXT, user TEXT, title TEXT,
    detail TEXT, mitre TEXT, source TEXT, evidence TEXT, status TEXT DEFAULT 'new'
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS offsets (path TEXT PRIMARY KEY, inode INTEGER, pos INTEGER);
CREATE TABLE IF NOT EXISTS fim (path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER, mode INTEGER, mtime REAL);
CREATE TABLE IF NOT EXISTS blocks (ip TEXT PRIMARY KEY, ts TEXT, reason TEXT, applied INTEGER);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS known_logins (user TEXT, ip TEXT, first TEXT, PRIMARY KEY(user, ip));
"""


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=15)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    # alerts
    def add_alert(self, a):
        ts = a["ts"].isoformat() if isinstance(a["ts"], datetime) else a["ts"]
        self.db.execute(
            "INSERT INTO alerts(ts,rule,severity,ip,user,title,detail,mitre,source,evidence) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (ts, a["rule"], a["severity"], a.get("ip"), a.get("user"), a["title"], a["detail"],
             a.get("mitre", ""), a.get("source", ""), a.get("evidence", "")))
        self.db.commit()

    def alerts(self, limit=500):
        rows = self.db.execute("SELECT * FROM alerts ORDER BY ts DESC, id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def set_status(self, alert_id, status):
        self.db.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
        self.db.commit()

    # offsets
    def get_offset(self, path):
        r = self.db.execute("SELECT inode,pos FROM offsets WHERE path=?", (path,)).fetchone()
        return (r["inode"], r["pos"]) if r else (None, 0)

    def set_offset(self, path, inode, pos):
        self.db.execute("INSERT OR REPLACE INTO offsets VALUES (?,?,?)", (path, inode, pos))
        self.db.commit()

    # fim
    def fim_all(self):
        return {r["path"]: dict(r) for r in self.db.execute("SELECT * FROM fim")}

    def fim_set(self, rec):
        self.db.execute("INSERT OR REPLACE INTO fim VALUES (:path,:sha256,:size,:mode,:mtime)", rec)

    def fim_delete(self, path):
        self.db.execute("DELETE FROM fim WHERE path=?", (path,))

    def commit(self):
        self.db.commit()

    # blocks
    def blocked(self):
        return {r["ip"]: dict(r) for r in self.db.execute("SELECT * FROM blocks")}

    def add_block(self, ip, ts, reason, applied):
        self.db.execute("INSERT OR REPLACE INTO blocks VALUES (?,?,?,?)", (ip, ts, reason, int(applied)))
        self.db.commit()

    # meta (small key/value settings kept with the data)
    def meta_get(self, key, default=None):
        r = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return r["value"] if r else default

    def meta_set(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, str(value)))
        self.db.commit()

    # remote logins seen before (for "first login from a new address" alerts)
    def known_logins(self):
        return {(r["user"], r["ip"]) for r in self.db.execute("SELECT user, ip FROM known_logins")}

    def add_known_login(self, user, ip, ts):
        self.db.execute("INSERT OR IGNORE INTO known_logins VALUES (?,?,?)", (user, ip, ts))
        self.db.commit()

    def stats_json(self):
        return json.dumps({"alerts": self.alerts(1000), "blocks": list(self.blocked().values())})
