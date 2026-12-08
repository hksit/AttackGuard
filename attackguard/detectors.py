"""Detection rules. Feed events in time order; each rule returns a list of alerts.

Alert fields: ts, rule, severity (low|medium|high|critical), ip, user, title, detail, mitre
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict, deque
from datetime import timedelta
from urllib.parse import unquote_plus

SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
RAISE = {"low": "medium", "medium": "high", "high": "critical", "critical": "critical"}
# rules that, when the source is inside your own network, mean a device there may be compromised
LATERAL_RULES = {"brute_force", "password_spray", "bruteforce_success", "port_scan", "admin_remote_login",
                 "new_remote_login", "web_attack_campaign", "web_command_injection", "web_sql_injection",
                 "web_webshell_access", "web_path_traversal", "web_log4shell", "web_scanner_tool", "web_enumeration"}
REMOTE_SERVICES = {"ssh", "rdp", "vnc", "winrm", "screensharing", "network"}
ADMIN_NAMES = {"root", "administrator", "admin"}
LEARN_DAYS = 7


def is_internal(ip):
    """True for addresses inside a private network (LAN, VPN), not loopback."""
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return a.is_private and not (a.is_loopback or a.is_link_local or a.is_unspecified)


def alert(ev, rule, severity, title, detail, mitre="", ip=None, user=None):
    return {"ts": ev["ts"], "rule": rule, "severity": severity,
            "ip": ip if ip is not None else ev.get("ip"),
            "user": user if user is not None else ev.get("user"),
            "title": title, "detail": detail, "mitre": mitre, "source": ev["source"],
            "evidence": ev["raw"][:500]}


class ThreatSet:
    """Known-bad addresses: single IPs and CIDR ranges (e.g. from threat-intelligence feeds). Fast lookups:
    one set probe per distinct prefix length."""

    def __init__(self, entries=()):
        self.ips, self.nets = set(), {}
        for e in entries:
            try:
                n = ipaddress.ip_network(str(e).strip(), strict=False)
            except ValueError:
                continue
            if n.num_addresses == 1:
                self.ips.add(str(n.network_address))
            else:
                self.nets.setdefault((n.version, n.prefixlen), set()).add(int(n.network_address))

    def __len__(self):
        return len(self.ips) + sum(len(v) for v in self.nets.values())

    def __contains__(self, ip):
        if ip in self.ips:
            return True
        if not self.nets:
            return False
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        bits = 32 if a.version == 4 else 128
        v = int(a)
        for (ver, plen), nets in self.nets.items():
            if ver == a.version and (v >> (bits - plen)) << (bits - plen) in nets:
                return True
        return False


class Window:
    """Per-key sliding window of (timestamp, value)."""

    def __init__(self, seconds):
        self.span = timedelta(seconds=seconds)
        self.data = defaultdict(deque)

    def add(self, key, ts, value=None):
        q = self.data[key]
        q.append((ts, value))
        while q and ts - q[0][0] > self.span:
            q.popleft()
        return q

    def get(self, key):
        return self.data.get(key, ())

    def clear(self, key):
        self.data.pop(key, None)


class Engine:
    def __init__(self, cfg):
        d = cfg.get("detection", {})
        self.bf_count = d.get("bruteforce_failures", 5)
        self.bf_window = d.get("bruteforce_window_seconds", 300)
        self.spray_users = d.get("spray_distinct_users", 5)
        self.scan_ports = d.get("portscan_distinct_ports", 10)
        self.scan_window = d.get("portscan_window_seconds", 120)
        self.web_burst = d.get("web_attack_hits_for_high", 5)
        self.web_404 = d.get("web_404_burst", 30)
        self.cooldown = timedelta(seconds=d.get("alert_cooldown_seconds", 900))
        self.offhours = d.get("work_hours_utc", None)  # e.g. [6, 20]
        self.allow = [ipaddress.ip_network(n, strict=False) for n in cfg.get("allowlist", [])]
        self.local_threats = list(cfg.get("_threat_ips", []))
        self.bad_ips = ThreatSet(self.local_threats)

        self.fails = Window(self.bf_window)
        self.fail_hist = Window(3600)          # remember failures for success-after-failure
        self.ports = Window(self.scan_window)
        self.web_hits = Window(600)
        self.web_nf = Window(60)
        self.last_alert = {}
        self.store = None
        self.known = set()
        self.learning_until = None

    def attach_store(self, store):
        """Remember remote logins between runs. The first 7 days only learn (no "new login" alerts)."""
        from datetime import datetime, timedelta, timezone
        self.store = store
        self.known = store.known_logins()
        since = store.meta_get("logins_learning_since")
        if not since:
            since = datetime.now(timezone.utc).isoformat()
            store.meta_set("logins_learning_since", since)
        self.learning_until = datetime.fromisoformat(since) + timedelta(days=LEARN_DAYS)

    def set_shared_threats(self, entries):
        """Add threat-intelligence entries from the console to the local threat list (replaces earlier ones)."""
        self.bad_ips = ThreatSet(self.local_threats + list(entries))

    # --------------------------------------------------------------- helpers
    def allowed(self, ip):
        if not ip or not self.allow:
            return False
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.allow)

    def _emit(self, out, a, key=None):
        """Suppress duplicate alerts for the same rule + key within the cooldown."""
        key = key or (a["rule"], a["ip"], a["user"])
        if a["rule"] in LATERAL_RULES and is_internal(a.get("ip")):
            # the attacker is already inside: a device on your network may be compromised (lateral movement)
            a["severity"] = RAISE[a["severity"]]
            a["title"] = f"Inside your network: {a['title']}"
            a["detail"] += (" The source is a device on your own network, so it may be compromised. Check it, "
                            "and isolate it from the AttackGuard Console if you cannot explain this.")
            a["mitre"] = (a.get("mitre") + " / " if a.get("mitre") else "") + "TA0008 Lateral Movement"
        last = self.last_alert.get(key)
        if last and a["ts"] - last < self.cooldown:
            return
        self.last_alert[key] = a["ts"]
        out.append(a)

    # ----------------------------------------------------------------- main
    def process(self, ev):
        out = []
        ip = ev.get("ip")
        if self.allowed(ip):
            return out
        if ip and ip in self.bad_ips:
            self._emit(out, alert(ev, "threat_intel", "high", f"Known-bad IP {ip} seen",
                                  f"{ip} is on your threat list and appeared in {ev['source']} ({ev['kind']}).",
                                  "TA0043"))
        k = ev["kind"]
        if k in ("login_fail", "invalid_user"):
            self._login_fail(ev, out)
        elif k == "login_ok":
            self._login_ok(ev, out)
        elif k == "priv_change":
            sev = "critical" if "CLEARED" in ev["extra"].get("action", "") else "high"
            self._emit(out, alert(ev, "privilege_change", sev,
                                  f"Account change: {ev['extra'].get('action')}",
                                  f"User '{ev['user']}': {ev['extra'].get('action')}. Confirm this was planned.",
                                  "T1136 / T1098 / T1070"), key=("priv", ev["raw"]))
        elif k == "sudo_fail":
            self._emit(out, alert(ev, "sudo_failure", "medium", f"Failed sudo by {ev['user']}",
                                  "A user tried to run admin commands and was refused.", "T1548"))
        elif k == "sudo":
            cmd = ev["extra"].get("command", "")
            if re.search(r"(/etc/shadow|/etc/sudoers|useradd|passwd|chmod\s+[0-7]*7[0-7]*\s+/|nc\s+-e|curl .*\|\s*(ba)?sh|wget .*\|\s*(ba)?sh|base64\s+-d|/dev/tcp/|history\s+-c|setenforce 0|ufw disable|iptables -F)", cmd):
                self._emit(out, alert(ev, "risky_sudo", "high", f"Risky admin command by {ev['user']}",
                                      f"sudo COMMAND={cmd}", "T1548 / T1059"), key=("sudo", ev["raw"]))
        elif k == "fw_drop":
            self._fw(ev, out)
        elif k == "http":
            self._web(ev, out)
        return out

    # ----------------------------------------------------------------- rules
    def _login_fail(self, ev, out):
        ip, ts = ev["ip"], ev["ts"]
        if not ip:
            return
        q = self.fails.add(ip, ts, ev["user"])
        self.fail_hist.add(ip, ts, ev["user"])
        users = {u for _, u in q if u}
        svc = ev["extra"].get("service", "login")
        if len(users) >= self.spray_users:
            self._emit(out, alert(ev, "password_spray", "high", f"Password spraying from {ip}",
                                  f"{len(q)} failed {svc} logins for {len(users)} different accounts in "
                                  f"{self.bf_window // 60} min: {', '.join(sorted(users)[:10])}",
                                  "T1110.003", user="(many)"), key=("spray", ip))
        elif len(q) >= self.bf_count:
            self._emit(out, alert(ev, "brute_force", "high", f"Brute-force {svc} login from {ip}",
                                  f"{len(q)} failed logins in {self.bf_window // 60} min "
                                  f"(accounts: {', '.join(sorted(users)[:5]) or 'unknown'}).",
                                  "T1110.001"), key=("bf", ip))

    def _login_ok(self, ev, out):
        ip, ts = ev["ip"], ev["ts"]
        if not ip:
            return
        hist = [(t, u) for t, u in self.fail_hist.get(ip) if ts - t <= self.fail_hist.span]
        if len(hist) >= self.bf_count:
            self._emit(out, alert(ev, "bruteforce_success", "critical",
                                  f"Successful login after {len(hist)} failures from {ip}",
                                  f"Account '{ev['user']}' logged in via {ev['extra'].get('service')} from an IP "
                                  "that was guessing passwords. Treat as possibly compromised: reset the password, "
                                  "check the session and block the IP.", "T1110 / T1078"))
            self.fail_hist.clear(ip)
        svc = str(ev["extra"].get("service") or "").lower()
        if self.store is not None and ev["user"] and svc in REMOTE_SERVICES and (ev["user"], ip) not in self.known:
            self.known.add((ev["user"], ip))
            self.store.add_known_login(ev["user"], ip, ts.isoformat())
            if self.learning_until and ts > self.learning_until:
                admin = ev["user"].lower() in ADMIN_NAMES
                self._emit(out, alert(ev, "new_remote_login", "high" if admin else "medium",
                                      f"First {svc} login{' as admin' if admin else ''} to '{ev['user']}' from {ip}",
                                      f"'{ev['user']}' has not logged in from {ip} before. Confirm this was the "
                                      "real person; attackers reuse stolen passwords to move between machines.",
                                      "T1078 / T1021"))
        if ev["user"] in ("root", "Administrator") and ev["extra"].get("service") in ("ssh", "rdp"):
            self._emit(out, alert(ev, "admin_remote_login", "medium",
                                  f"Direct remote login as {ev['user']} from {ip}",
                                  "Direct admin logins over the network should normally be disabled.", "T1078.003"))
        if self.offhours:
            start, end = self.offhours
            if not (start <= ts.hour < end):
                self._emit(out, alert(ev, "offhours_login", "low",
                                      f"Login outside work hours: {ev['user']} from {ip}",
                                      f"Login at {ts:%H:%M} UTC, outside {start}:00-{end}:00.", "T1078"))

    def _fw(self, ev, out):
        ip, port = ev["ip"], ev["extra"].get("port")
        if not ip or port is None:
            return
        q = self.ports.add(ip, ev["ts"], port)
        ports = {p for _, p in q}
        if len(ports) >= self.scan_ports:
            sample = ", ".join(str(p) for p in sorted(ports)[:15])
            self._emit(out, alert(ev, "port_scan", "medium", f"Port scan from {ip}",
                                  f"{len(ports)} different ports probed in {self.scan_window} s (blocked by "
                                  f"firewall): {sample}", "T1046"), key=("scan", ip))

    WEB_SIGS = [
        ("sql_injection", "high", "T1190", re.compile(
            r"(\bunion\b.{0,20}\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*or\s*'|sleep\(\d+\)|benchmark\(|"
            r"information_schema|\bwaitfor\s+delay\b|;\s*drop\s+table|xp_cmdshell)", re.I)),
        ("xss", "medium", "T1059.007", re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=)", re.I)),
        ("path_traversal", "high", "T1083", re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini|boot\.ini|c:\\windows)", re.I)),
        ("command_injection", "critical", "T1059", re.compile(
            r"(;|\||`|\$\()\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh|powershell|cmd)\b", re.I)),
        ("log4shell", "critical", "T1190", re.compile(r"\$\{(jndi|\$\{lower|env:|::-j)", re.I)),
        ("sensitive_file_probe", "medium", "T1595.003", re.compile(
            r"(/\.env\b|/\.git/|/\.aws/|/wp-config\.php|/phpmyadmin|/\.htpasswd|/server-status|/actuator/|"
            r"/config\.json|/backup\.(zip|sql|tar)|/\.ssh/|/id_rsa)", re.I)),
        ("webshell_access", "critical", "T1505.003", re.compile(
            r"(/(shell|cmd|c99|r57|wso|b374k)\.(php|aspx?|jsp)|\?cmd=|\?exec=)", re.I)),
    ]
    SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|wpscan|acunetix|nessus|"
                            r"openvas|hydra|fuzz|feroxbuster)", re.I)

    def _web(self, ev, out):
        ip = ev["ip"]
        x = ev["extra"]
        path = unquote_plus(unquote_plus(x.get("path", "")))
        hits = []
        for name, sev, mitre, rx in self.WEB_SIGS:
            if rx.search(path):
                hits.append((name, sev, mitre))
        if self.SCANNER_UA.search(x.get("agent", "")):
            hits.append(("scanner_tool", "medium", "T1595.002"))
        for name, sev, mitre in hits:
            q = self.web_hits.add(ip, ev["ts"], name)
            ok = " (server answered OK: check whether it worked)" if x.get("status") == 200 and sev in ("high", "critical") else ""
            self._emit(out, alert(ev, f"web_{name}", sev, f"Web attack ({name.replace('_', ' ')}) from {ip}",
                                  f"{x.get('method')} {x.get('path')[:200]} -> HTTP {x.get('status')}{ok}.", mitre),
                       key=(f"web_{name}", ip))
            if len(q) >= self.web_burst:
                kinds = sorted({v for _, v in q})
                self._emit(out, alert(ev, "web_attack_campaign", "high", f"Sustained web attack from {ip}",
                                      f"{len(q)} malicious requests in 10 min ({', '.join(kinds)}).", "T1190"),
                           key=("webcamp", ip))
        if x.get("status") == 404:
            q = self.web_nf.add(ip, ev["ts"])
            if len(q) >= self.web_404:
                self._emit(out, alert(ev, "web_enumeration", "medium", f"Directory/file enumeration from {ip}",
                                      f"{len(q)} 'not found' responses in 1 minute.", "T1595.003"),
                           key=("enum", ip))
