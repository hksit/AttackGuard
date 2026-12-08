"""Console database (SQLite, WAL mode). One connection shared by all request threads behind a lock."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY, hostname TEXT, os TEXT, os_detail TEXT, version TEXT, addr TEXT,
    enrolled_at TEXT, last_seen TEXT, cert_serial TEXT, cert_expires TEXT, revoked INTEGER DEFAULT 0,
    hardening TEXT, hardening_at TEXT, block_status TEXT, blocks_rev INTEGER DEFAULT 0, note TEXT DEFAULT '',
    offline_alerted INTEGER DEFAULT 0, isolate INTEGER DEFAULT 0, isolation TEXT DEFAULT 'none', allowlist TEXT,
    edition TEXT DEFAULT 'standard', linked_to TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT, local_id INTEGER, ts TEXT, received TEXT,
    rule TEXT, severity TEXT, ip TEXT, user TEXT, title TEXT, detail TEXT, mitre TEXT, source TEXT,
    evidence TEXT, status TEXT DEFAULT 'new', UNIQUE(agent_id, local_id)
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS alerts_agent ON alerts(agent_id, ts);
CREATE INDEX IF NOT EXISTS alerts_ip ON alerts(ip);
CREATE TABLE IF NOT EXISTS blocks (
    ip TEXT PRIMARY KEY, reason TEXT, created_by TEXT, created_at TEXT, expires_at TEXT
);
CREATE TABLE IF NOT EXISTS enroll_tokens (
    hash TEXT PRIMARY KEY, created_by TEXT, created_at TEXT, expires_at TEXT, uses_left INTEGER, note TEXT
);
CREATE TABLE IF NOT EXISTS users (
    name TEXT PRIMARY KEY, pw_hash TEXT, totp_secret TEXT, role TEXT, failed INTEGER DEFAULT 0,
    locked_until REAL DEFAULT 0, totp_last INTEGER DEFAULT 0, created_at TEXT, last_login TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    hash TEXT PRIMARY KEY, user TEXT, csrf TEXT, created REAL, last_seen REAL, ip TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, user TEXT, ip TEXT, action TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS threat_ips (entry TEXT, feed TEXT, PRIMARY KEY(entry, feed));
"""


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class DB:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA synchronous=NORMAL")
        have = {r[1] for r in self.db.execute("PRAGMA table_info(agents)")}   # upgrade older databases
        for col, decl in (("isolate", "INTEGER DEFAULT 0"), ("isolation", "TEXT DEFAULT 'none'"), ("allowlist", "TEXT"),
                          ("edition", "TEXT DEFAULT 'standard'"), ("linked_to", "TEXT")):
            if col not in have:
                self.db.execute(f"ALTER TABLE agents ADD COLUMN {col} {decl}")

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        with self.lock:
            r = self.db.execute(sql, args).fetchone()
            return dict(r) if r else None

    def x(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args)

    def many(self, sql, rows):
        with self.lock:
            self.db.execute("BEGIN")
            try:
                n = 0
                for r in rows:
                    n += self.db.execute(sql, r).rowcount
                self.db.execute("COMMIT")
                return n
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    # settings (JSON values)
    def get(self, key, default=None):
        r = self.one("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(r["value"]) if r else default

    def put(self, key, value):
        self.x("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, json.dumps(value)))

    def bump(self, key):
        with self.lock:
            v = int(self.get(key, 0)) + 1
            self.put(key, v)
            return v

    def audit(self, user, ip, action, detail=""):
        self.x("INSERT INTO audit(ts,user,ip,action,detail) VALUES (?,?,?,?,?)", (now_iso(), user, ip, action, detail))
