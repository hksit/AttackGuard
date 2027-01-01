"""Bot defence: recognise automated (bot) attacks and answer them with timed firewall bans.

Strictly defensive: it only changes the firewall of the computer it runs on. It never connects to the attacker.

Detects, on top of the rules in detectors.py:
    bot_credential_stuffing   one address trying many logins on a website
    bot_distributed_login     a botnet guessing one account / login page, a few tries from each address
    bot_http_flood            one address sending far more requests than a person could
    bot_distributed_flood     many addresses overloading the website together (alert only)
    bot_exploit_scanner       one address probing for several well-known weak spots
    bot_fake_crawler          claims to be Google/Bing/Yandex but its DNS name says otherwise
    bot_trap                  opened a hidden page that no person can see (optional, see trap_paths)
"""
from __future__ import annotations

import json
import queue
import re
import socket
import sys
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

from .detectors import SEV_ORDER, alert
from .respond import Responder, unblock

DEFAULTS = {
    "enabled": True,
    "mode": "inherit",           # inherit (same as response.mode) | auto | suggest | off
    "ban_minutes": [60, 1440, 10080, 43200],  # 1st, 2nd, 3rd, later offences: 1 hour, 1 day, 7 days, 30 days
    "react_seconds": 5,          # how often logs are read while mode is auto
    "max_bans_per_hour": 200,    # safety brake
    "login_failures": 10,        # refused web logins from one address in 5 minutes
    "login_attempts": 60,        # web logins from one address in 5 minutes, whatever the answer
    "botnet_addresses": 8,       # addresses failing on the same account (SSH/RDP/Windows) in 30 minutes
    "web_botnet_addresses": 20,  # addresses refused on the same login page in 10 minutes
    "flood_pages_per_minute": 240,
    "flood_requests_per_minute": 1200,        # including images, scripts and styles
    "site_flood_requests_per_minute": 6000,
    "site_flood_addresses": 50,
    "scanner_probes": 4,         # different weak spots probed in 10 minutes
    "trap_paths": [],            # e.g. ["/do-not-open/"]
    "verify_crawlers": True,
}
MODES = ("inherit", "auto", "suggest", "off")

SCHEMA = """
CREATE TABLE IF NOT EXISTS bot_bans (ip TEXT PRIMARY KEY, strikes INTEGER, banned_at TEXT, expires TEXT,
                                     rule TEXT, active INTEGER);
CREATE TABLE IF NOT EXISTS bot_good (ip TEXT PRIMARY KEY, ts TEXT);
CREATE TABLE IF NOT EXISTS bot_state (key TEXT PRIMARY KEY, value TEXT);
"""
# existing rules that are normally triggered by bots; in auto mode they get a timed ban too
BOT_LIKE = {"brute_force", "password_spray", "bruteforce_success", "threat_intel"}

LOGIN_PATH = re.compile(r"(/wp-login\.php|/xmlrpc\.php|/(log-?in|log-?on|sign[-_]?in|auth|authenticate)"
                        r"(\.(php|aspx?|jsp|html?|do))?/?$)", re.I)
ASSET = re.compile(r"\.(css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|mp4|webm)$", re.I)
PROBE = re.compile(
    r"(/\.env|/\.git/|/\.aws/|/\.ssh/|/\.vscode/|/\.ds_store|/wp-config|/wp-admin/(setup-config|install)|/wp-login\.php|"
    r"/xmlrpc\.php|/phpmyadmin|/pma/|/adminer|/vendor/phpunit|/_ignition/|/telescope/|/cgi-bin/|/boaform/|/hnap1|"
    r"/goform/|/manager/html|/solr/|/actuator|/druid/|/jenkins|/hudson|/geoserver|/owa/|/autodiscover|/ecp/|"
    r"/remote/login|/dana-na/|/server-status|/phpinfo|/info\.php|/backup\.|/dump\.sql|/database\.sql|/config\.json|"
    r"/\.htpasswd|/id_rsa|/shell\.php|/eval-stdin)", re.I)
# user agent -> the DNS names its owner publishes for it
CRAWLERS = [
    ("Googlebot", re.compile(r"googlebot|adsbot-google", re.I), (".googlebot.com", ".google.com")),
    ("Bingbot", re.compile(r"bingbot", re.I), (".search.msn.com",)),
    ("YandexBot", re.compile(r"yandexbot", re.I), (".yandex.ru", ".yandex.net", ".yandex.com")),
]
DNS_CONTROL = "66.249.66.1"  # a real Googlebot address: proves reverse DNS works here before "no name" counts
REFUSED = {400, 401, 403, 422, 429}
SHARED_AGENTS = 10


def ensure(store):
    store.db.executescript(SCHEMA)


def _now():
    return datetime.now(timezone.utc)


class Recent:
    """Sliding window per key with bounded memory: a flood must not be able to fill this computer's memory."""

    def __init__(self, seconds, per_key=2000, keys=20000):
        self.span, self.per_key, self.keys = timedelta(seconds=seconds), per_key, keys
        self.data = OrderedDict()

    def add(self, key, ts, value=None):
        q = self.data.get(key)
        if q is None:
            q = self.data[key] = deque(maxlen=self.per_key)
            if len(self.data) > self.keys:
                self.data.popitem(last=False)
        else:
            self.data.move_to_end(key)
        q.append((ts, value))
        while q and ts - q[0][0] > self.span:
            q.popleft()
        return q

    def values(self, key, ts):
        return [v for t, v in self.data.get(key, ()) if ts - t <= self.span]


def _reverse(ip):
    """DNS name of an address; None = it has no name; OSError = DNS did not answer."""
    try:
        return socket.gethostbyaddr(ip)[0].lower().rstrip(".")
    except OSError as e:
        if isinstance(e, socket.herror) and e.errno in (1, 11001, 11004):
            return None
        raise


def check_crawler(ip, suffixes, reverse=_reverse, forward=None):
    """'real', 'fake' or 'unknown' (DNS could not answer: never act on that)."""
    forward = forward or (lambda n: {a[4][0] for a in socket.getaddrinfo(n, None)})
    try:
        name = reverse(ip)
        if name is None:
            control = reverse(DNS_CONTROL)
            return "fake" if control and control.endswith(".googlebot.com") else "unknown"
        if not name.endswith(suffixes):
            return "fake"
        return "real" if ip in forward(name) else "fake"  # a fake reverse name does not resolve back
    except OSError:
        return "unknown"


class BotGuard:
    def __init__(self, cfg, store, engine, respond):
        c = {**DEFAULTS, **(cfg.get("bot_defence") or {})}
        if c["mode"] not in MODES:
            raise ValueError(f"bot_defence.mode must be one of {', '.join(MODES)}, not {c['mode']!r}")
        self.c, self.cfg, self.store, self.engine, self.main = c, cfg, store, engine, respond
        ensure(store)
        self.enabled = bool(c["enabled"]) and c["mode"] != "off"
        self.mode = (respond.mode if c["mode"] == "inherit" else c["mode"]) if self.enabled else "off"
        self.resp = Responder({**cfg, "response": {**cfg.get("response", {}), "mode": self.mode}}, store)
        if not self.active:
            self.resp.blocked = respond.blocked  # one list of suggestions
        self.fails = Recent(300)
        self.logins = Recent(300)
        self.account = Recent(1800)
        self.page_fail = Recent(600)
        self.pages = Recent(60, int(c["flood_pages_per_minute"]) + 1)
        self.hits = Recent(60, int(c["flood_requests_per_minute"]) + 1)
        self.site = Recent(60, int(c["site_flood_requests_per_minute"]) + 1, 50)
        self.probes = Recent(600)
        self.agents = Recent(600, 200)
        self.claims = Recent(600, 50)
        self.last = Recent(3600, 1, 50000)
        self.good = {r["ip"] for r in store.db.execute("SELECT ip FROM bot_good WHERE ts>?",
                                                       ((_now() - timedelta(days=30)).isoformat(),))}
        self.bans = deque()
        self.verdict = OrderedDict()
        self.found = []
        self.q = queue.Queue(500)
        self.thread = None
        store.db.execute("INSERT OR REPLACE INTO bot_state VALUES ('mode',?)", (self.mode,))
        store.db.commit()

    @property
    def active(self):
        return self.mode == "auto"

    # ------------------------------------------------------------ detection
    def _raise(self, out, key, ev, rule, severity, title, detail, mitre, every=900, **kw):
        prev = self.last.data.get(key)
        if prev and ev["ts"] - prev[-1][0] < timedelta(seconds=every):
            return
        self.last.add(key, ev["ts"])
        out.append(alert(ev, rule, severity, title, detail, mitre, **kw))

    def process(self, ev):
        out = []
        ip = ev.get("ip")
        if not self.enabled or not ip or self.engine.allowed(ip):
            return out
        k = ev["kind"]
        if k == "login_ok":
            if ip not in self.good:
                self.good.add(ip)
                self.store.db.execute("INSERT OR REPLACE INTO bot_good VALUES (?,?)", (ip, _now().isoformat()))
                self.store.db.commit()
        elif k in ("login_fail", "invalid_user"):
            self._account(ev, out)
        elif k == "http":
            self._http(ev, out)
        return out

    def _account(self, ev, out):
        ip, ts, user = ev["ip"], ev["ts"], ev["user"]
        if not user:
            return
        key = user.lower()
        prev = self.account.data.get(key, ())
        # sshd writes two lines for one attempt on an unknown account: count it once
        if any(i == ip and ts - t < timedelta(seconds=3) for t, i in list(prev)[-50:]):
            return
        ips = [i for _, i in self.account.add(key, ts, ip)]
        n = len(set(ips))
        if n < self.c["botnet_addresses"]:
            return
        self._raise(out, ("acct", key), ev, "bot_distributed_login", "high",
                    f"Botnet guessing the password of '{user}'",
                    f"{len(ips)} failed logins from {n} different addresses in 30 min. Each address tries only a few "
                    "times to stay under the normal limit. Use a strong password with MFA, or SSH keys.",
                    "T1110.003 / T1584.005", every=3600, ip="")
        # repeat offenders in the campaign are banned one by one; one mistyped password is not enough, and an
        # address that has logged in successfully before is left alone
        for i in set(ips):
            if ips.count(i) >= 2 and i not in self.good:
                self.ban({**alert(ev, "bot_distributed_login", "high", f"Part of a botnet guessing '{user}'", "",
                                  ip=i)})

    def shared(self, ip, ts):
        """Many different browsers behind one address: an office, mobile network, proxy or CDN."""
        return len(set(self.agents.values(ip, ts))) >= SHARED_AGENTS

    def _http(self, ev, out):
        ip, ts, x = ev["ip"], ev["ts"], ev["extra"]
        path = unquote(x.get("path", "").split("?")[0])
        status, agent = x.get("status") or 0, x.get("agent") or ""
        login = x.get("method") == "POST" and LOGIN_PATH.search(path)
        if agent and status < 400 and not login:
            self.agents.add(ip, ts, agent[:200])
        note = (" This address looks shared (many different browsers), so it is not banned automatically. If it is your "
                "proxy or CDN, add it to the allowlist; if not, block it by hand." if self.shared(ip, ts) else "")

        for t in self.c["trap_paths"]:
            if path.startswith(t):
                self._raise(out, ("trap", ip), ev, "bot_trap", "high", f"Bot caught in the trap page: {ip}",
                            f"It opened {t}, a hidden page that people cannot see and honest crawlers are told to skip."
                            + note, "T1595")
        if PROBE.search(path) and not 200 <= status < 300:
            seen = {v for _, v in self.probes.add(ip, ts, PROBE.search(path).group(1).lower())}
            if len(seen) >= self.c["scanner_probes"]:
                self._raise(out, ("probe", ip), ev, "bot_exploit_scanner", "high", f"Exploit bot scanning from {ip}",
                            f"Tried {len(seen)} well-known weak spots in 10 min: {', '.join(sorted(seen)[:8])}." + note,
                            "T1595.002")
        if login:
            n = len(self.logins.add(ip, ts))
            bad = len(self.fails.add(ip, ts)) if status in REFUSED else len(self.fails.values(ip, ts))
            if bad >= self.c["login_failures"] or n >= self.c["login_attempts"]:
                self._raise(out, ("stuff", ip), ev, "bot_credential_stuffing", "high",
                            f"Bot trying stolen passwords from {ip}",
                            f"{n} login attempts on {path} in 5 min, {bad} refused. Bots replay leaked passwords from "
                            "other websites. Turn on MFA and check for accounts that logged in from this address."
                            + note, "T1110.004")
            if status in REFUSED:
                ips = {v for _, v in self.page_fail.add(path.lower(), ts, ip)}
                if len(ips) >= self.c["web_botnet_addresses"]:
                    self._raise(out, ("page", path.lower()), ev, "bot_distributed_login", "high",
                                f"Botnet attacking the login page {path}",
                                f"Refused logins from {len(ips)} different addresses in 10 min. Real customers can be "
                                "among them, so they are not banned as a group. Turn on MFA or a CAPTCHA on this page.",
                                "T1110.004 / T1584.005", every=3600, ip="", user="(many)")
        crawler = self._crawler(ev, out, agent)
        n_all = len(self.hits.add(ip, ts))
        n_page = len(self.pages.data.get(ip, ())) if ASSET.search(path) else len(self.pages.add(ip, ts))
        if (n_page >= self.c["flood_pages_per_minute"] and not ASSET.search(path)
                or n_all >= self.c["flood_requests_per_minute"]) and crawler != "real":
            self._raise(out, ("flood", ip), ev, "bot_http_flood", "high", f"Request flood from {ip}",
                        f"At least {max(n_page, n_all)} requests in 1 minute, far more than a person can make." + note,
                        "T1499.002")
        total = self.site.add(ev["source"], ts, ip)
        if len(total) >= self.c["site_flood_requests_per_minute"]:
            if ("site", ev["source"]) not in self.last.data or \
                    ts - self.last.data[("site", ev["source"])][-1][0] >= timedelta(hours=1):
                n = len({v for _, v in total})
                if n >= self.c["site_flood_addresses"]:
                    self._raise(out, ("site", ev["source"]), ev, "bot_distributed_flood", "critical",
                                f"Website '{ev['source']}' is being flooded by many addresses",
                                f"At least {len(total)} requests in 1 minute from {n} addresses. If this is not a busy "
                                "day, it is a DDoS attack: turn on protection at your CDN or internet provider, "
                                "because one computer's firewall cannot absorb it.", "T1498 / T1499.002", every=3600,
                                ip="")

    # ------------------------------------------------- real or fake crawler?
    def _crawler(self, ev, out, agent):
        """None (does not claim to be one), 'real', 'fake' or 'unknown'."""
        hit = next(((n, s) for n, rx, s in CRAWLERS if rx.search(agent)), None)
        if not hit:
            return None
        if not self.c["verify_crawlers"]:
            return "unknown"
        key = (ev["ip"], hit[0])
        many = len(self.claims.add(key, ev["ts"])) >= 5  # people testing with a changed browser name send fewer
        v = self.verdict.get(key)
        if v is None:
            self.verdict[key] = v = "unknown"
            if len(self.verdict) > 5000:
                self.verdict.popitem(last=False)
            try:
                self.q.put_nowait((key, hit[1]))
            except queue.Full:
                del self.verdict[key]
            if not self.thread:
                self.thread = threading.Thread(target=self._dns, name="crawler-check", daemon=True)
                self.thread.start()
        if many and v != "real":
            self.found.append((key, ev))
            del self.found[:-1000]
        return v

    def _dns(self):
        while True:
            key, suffixes = self.q.get()
            try:
                self.verdict[key] = check_crawler(key[0], suffixes)
            except Exception:
                pass
            finally:
                self.q.task_done()

    def _crawler_results(self):
        out, end = [], time.monotonic() + 2
        while self.found and self.q.unfinished_tasks and time.monotonic() < end:
            time.sleep(0.05)
        later = {}
        for key, ev in self.found:
            v = self.verdict.get(key, "unknown")
            if v == "fake":
                self._raise(out, ("fake",) + key, ev, "bot_fake_crawler", "high", f"Fake {key[1]} from {key[0]}",
                            f"It says it is {key[1]}, but its DNS name does not belong to that company. Bots do this to "
                            "get past security rules.", "T1036")
            elif v == "unknown" and self.q.unfinished_tasks:
                later[key] = ev
        self.found = list(later.items())
        return out

    # ------------------------------------------------------------- response
    def wants(self, a):
        """True if the bot defence answers this alert instead of the normal responder."""
        if not self.enabled:
            return False
        if a["rule"].startswith("bot_"):
            return True
        return self.active and self.main.mode != "auto" and \
            (a["rule"] in BOT_LIKE or a["rule"].startswith("web_")) and SEV_ORDER[a["severity"]] >= 3

    def ban(self, a):
        """Ban the address for a limited time (or suggest it). Returns a short note, or None."""
        ip = a.get("ip")
        if self.mode == "off" or not ip or SEV_ORDER[a["severity"]] < self.resp.min_sev:
            return None
        if self.active:
            if _now() - a["ts"] > timedelta(hours=1):
                return None  # an old log entry: that attack is over
            if self.shared(ip, a["ts"]):
                return None
            seen = {v for k, v in self.verdict.items() if k[0] == ip}
            if "real" in seen or ("unknown" in seen and a["rule"] == "bot_http_flood"):
                return None  # banning a real search engine would remove the website from its results
            self.resp.blocked = {i for i, r in self.store.blocked().items() if r["applied"]}
            if ip in self.resp.blocked or not self.resp.safe_to_block(ip):
                return None
            t = time.monotonic()
            while self.bans and t - self.bans[0] > 3600:
                self.bans.popleft()
            if len(self.bans) >= self.c["max_bans_per_hour"]:
                if not self.last.values("brake", _now()):
                    self.last.add("brake", _now())
                    self.brake = alert(a | {"raw": ""}, "bot_ban_limit", "critical", "Bot defence reached its ban limit",
                                       f"{len(self.bans)} addresses were banned in the last hour. New bans wait, in "
                                       "case something is wrong. Check the dashboard; raise max_bans_per_hour if the "
                                       "attack is real.", "T1498", ip="", user="")
                return None
        note = self.resp.handle(a)
        if not note or not note.startswith("BLOCKED"):
            return self._say(note)
        self.bans.append(time.monotonic())
        self.main.blocked.add(ip)
        now = _now()
        old = self.store.db.execute("SELECT strikes, banned_at FROM bot_bans WHERE ip=?", (ip,)).fetchone()
        strikes = old["strikes"] + 1 if old and old["banned_at"] > (now - timedelta(days=90)).isoformat() else 1
        ladder = self.c["ban_minutes"]
        mins = ladder[min(strikes, len(ladder)) - 1]
        until = now + timedelta(minutes=mins)
        self.store.db.execute("INSERT OR REPLACE INTO bot_bans VALUES (?,?,?,?,?,1)",
                              (ip, strikes, now.isoformat(), until.isoformat(), a["rule"]))
        self.store.db.commit()
        return self._say(f"banned {ip} for {_span(mins)} (offence {strikes}), until {until:%Y-%m-%d %H:%M} UTC")

    def _say(self, note):
        if note and not self.quiet:
            print(f"    -> bot defence: {note}", flush=True)
        return note

    brake = None
    quiet = False
    retry_dns = 0

    def tick(self):
        """Run after each read of the logs: finished crawler checks, ended bans. Returns new alerts."""
        if not self.enabled:
            return []
        out = self._crawler_results()
        if self.brake:
            out.append(self.brake)
            self.brake = None
        have = self.store.blocked()
        self.main.blocked &= set(have)  # an address you unblocked by hand can be blocked again if it returns
        if time.monotonic() > self.retry_dns and not self.q.unfinished_tasks:
            self.retry_dns = time.monotonic() + 600
            self.verdict = OrderedDict((k, v) for k, v in self.verdict.items() if v != "unknown")
        for r in self.store.db.execute("SELECT ip, expires FROM bot_bans WHERE active=1").fetchall():
            ip = r["ip"]
            if ip in have:
                if r["expires"] > _now().isoformat():
                    continue
                res = unblock(self.store, self.cfg, {ip})
                if not res or not res[0][1]:
                    print(f"[attackguard] could not end the ban of {ip}: {res[0][2] if res else ''}", file=sys.stderr)
                    continue
                self._say(f"ban of {ip} ended")
            self.main.blocked.discard(ip)
            self.store.db.execute("UPDATE bot_bans SET active=0 WHERE ip=?", (ip,))
            self.store.db.commit()
        return out


def _span(mins):
    for size, name in ((1440, "day"), (60, "hour"), (1, "minute")):
        if mins >= size and mins % size == 0:
            n = mins // size
            return f"{n} {name}{'s' if n != 1 else ''}"
    return f"{mins} minutes"


def summary(store):
    """For the dashboard and 'attackguard bots'."""
    ensure(store)
    st = {r["key"]: r["value"] for r in store.db.execute("SELECT * FROM bot_state")}
    blocked = store.blocked()
    bans = [dict(r) for r in store.db.execute("SELECT * FROM bot_bans ORDER BY banned_at DESC LIMIT 500")]
    for b in bans:
        b["active"] = bool(b["active"] and b["ip"] in blocked)
    week = (_now() - timedelta(days=7)).isoformat()
    rules = {r["rule"]: r["n"] for r in store.db.execute(
        "SELECT rule, COUNT(*) n FROM alerts WHERE rule LIKE 'bot\\_%' ESCAPE '\\' AND ts>? GROUP BY rule", (week,))}
    return {"mode": st.get("mode", "not started"), "bans": bans, "week": rules}


def set_mode(path, mode):
    """Change only bot_defence.mode in the settings file."""
    import os
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    cfg.setdefault("bot_defence", {})["mode"] = mode
    st = os.stat(path)
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, st.st_mode & 0o777)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, path)
