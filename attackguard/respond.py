"""Protection: block attacking IPs on the local firewall.

Default mode is "suggest": AttackGuard writes the commands to blocklist file and shows them,
but changes nothing. Set response.mode to "auto" to apply them automatically.
It never blocks allowlisted networks, private/loopback addresses (unless allowed), or your own admin IPs.
"""
from __future__ import annotations

import ipaddress
import platform
import shutil
import subprocess
from datetime import datetime, timezone

from .detectors import SEV_ORDER


def block_commands(ip, backend):
    if backend == "ufw":
        return [["ufw", "insert", "1", "deny", "from", ip]]
    if backend == "iptables":
        return [["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]]
    if backend == "firewalld":
        return [["firewall-cmd", "--permanent", "--add-rich-rule",
                 f"rule family='ipv{ipaddress.ip_address(ip).version}' source address='{ip}' reject"],
                ["firewall-cmd", "--reload"]]
    if backend == "pf":  # macOS: needs the <attackguard> table from deploy/macos/pf-anchor.conf
        return [["pfctl", "-a", "attackguard", "-t", "attackguard", "-T", "add", ip]]
    if backend == "windows":
        name = f"AttackGuard block {ip}"
        return [["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in",
                 "action=block", f"remoteip={ip}"]]
    raise ValueError(f"unknown firewall backend {backend}")


def unblock_commands(ip, backend):
    if backend == "ufw":
        return [["ufw", "delete", "deny", "from", ip]]
    if backend == "iptables":
        return [["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]]
    if backend == "firewalld":
        return [["firewall-cmd", "--permanent", "--remove-rich-rule",
                 f"rule family='ipv{ipaddress.ip_address(ip).version}' source address='{ip}' reject"],
                ["firewall-cmd", "--reload"]]
    if backend == "pf":
        return [["pfctl", "-a", "attackguard", "-t", "attackguard", "-T", "delete", ip]]
    if backend == "windows":
        return [["netsh", "advfirewall", "firewall", "delete", "rule", f"name=AttackGuard block {ip}"]]
    raise ValueError(f"unknown firewall backend {backend}")


def unblock(store, cfg, ips=None):
    """Remove firewall blocks AttackGuard added. ips=None means all. Returns list of (ip, ok, message)."""
    r = cfg.get("response", {})
    backend = detect_backend() if r.get("firewall", "auto") == "auto" else r["firewall"]
    out = []
    for ip, rec in store.blocked().items():
        if ips and ip not in ips:
            continue
        ok, msg = True, "removed from list (was only suggested)"
        if rec["applied"]:
            try:
                for c in unblock_commands(ip, backend):
                    subprocess.run(c, check=True, capture_output=True, timeout=30)
                msg = "firewall rule removed"
            except Exception as e:
                ok, msg = False, f"could not remove firewall rule: {e}"
        if ok:
            store.db.execute("DELETE FROM blocks WHERE ip=?", (ip,))
            store.db.commit()
        out.append((ip, ok, msg))
    return out


def detect_backend():
    if platform.system() == "Windows":
        return "windows"
    if platform.system() == "Darwin":
        return "pf"
    for b, exe in (("ufw", "ufw"), ("firewalld", "firewall-cmd"), ("iptables", "iptables")):
        if shutil.which(exe):
            return b
    return "iptables"


class Responder:
    def __init__(self, cfg, store):
        r = cfg.get("response", {})
        self.mode = r.get("mode", "suggest")  # off | suggest | auto
        self.min_sev = SEV_ORDER[r.get("min_severity", "high")]
        self.backend = r.get("firewall", "auto")
        self.allow_private = r.get("allow_blocking_private_ips", False)
        self.file = r.get("blocklist_file", "blocklist-commands.txt")
        self.allow = [ipaddress.ip_network(n, strict=False) for n in cfg.get("allowlist", [])]
        self.store = store
        self.blocked = set(store.blocked())

    def safe_to_block(self, ip, allow_lan=False, protected=()):
        """allow_lan: the console asked to block an address inside the network (lateral movement).
        Loopback, link-local, multicast, the allowlist and `protected` (this machine's gateway, DNS servers,
        own addresses and the console) are never blocked."""
        try:
            a = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False
        if any(a in n for n in self.allow) or str(a) in protected:
            return False
        if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
            return False
        if (a.is_private or a.is_reserved) and not (self.allow_private or (allow_lan and a.is_private)):
            return False
        return True

    def handle(self, a):
        """Returns a short note about what was done, or None."""
        ip = a.get("ip")
        if self.mode == "off" or not ip or ip in self.blocked or SEV_ORDER[a["severity"]] < self.min_sev:
            return None
        if not self.safe_to_block(ip):
            return None
        backend = detect_backend() if self.backend == "auto" else self.backend
        cmds = block_commands(ip, backend)
        applied = False
        note = "suggested"
        if self.mode == "auto":
            try:
                for c in cmds:
                    subprocess.run(c, check=True, capture_output=True, timeout=30)
                applied, note = True, "BLOCKED"
            except Exception as e:
                note = f"auto-block failed ({e}); run the command manually"
        with open(self.file, "a", encoding="utf-8") as f:
            f.write(f"# {datetime.now(timezone.utc):%Y-%m-%d %H:%M} {a['title']} [{note}]\n")
            for c in cmds:
                f.write(" ".join(f'"{x}"' if " " in x else x for x in c) + "\n")
        self.store.add_block(ip, datetime.now(timezone.utc).isoformat(), a["title"], applied)
        self.blocked.add(ip)
        return f"{note}: {' '.join(cmds[0])}"
