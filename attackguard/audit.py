"""Hardening audit for the local machine (Linux, macOS or Windows): finds weak settings that attackers use."""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys


def _sshd(path="/etc/ssh/sshd_config"):
    conf = {}
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line and not line.lower().startswith("match"):
                    k, _, v = line.partition(" ")
                    conf.setdefault(k.lower(), v.strip().lower())
    except OSError:
        return None
    return conf


def _cmd(args, timeout=20):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout + r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, str(e)


def run(root="/"):
    """Return list of (status, check, advice). status: PASS | WARN | FAIL | INFO."""
    if root == "/" and sys.platform == "win32":
        return run_windows()
    if root == "/" and sys.platform == "darwin":
        return run_macos()
    return run_linux(root)


def run_macos():
    out = []
    _, o = _cmd(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    on = "enabled" in o.lower() and "disabled" not in o.lower()
    out.append(("PASS" if on else "FAIL", "macOS Firewall",
                "On" if on else "Turn on: System Settings > Network > Firewall."))
    _, o = _cmd(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"])
    st = "enabled" in o.lower() or " on" in o.lower()
    out.append(("PASS" if st else "WARN", "Firewall stealth mode",
                "On" if st else "Enable stealth mode so the Mac does not answer scans."))
    _, o = _cmd(["csrutil", "status"])
    out.append(("PASS" if "enabled" in o.lower() else "FAIL", "System Integrity Protection",
                o.strip() or "unknown"))
    _, o = _cmd(["spctl", "--status"])
    out.append(("PASS" if "enabled" in o.lower() else "FAIL", "Gatekeeper", o.strip() or "unknown"))
    _, o = _cmd(["fdesetup", "status"])
    out.append(("PASS" if "is on" in o.lower() else "WARN", "FileVault disk encryption", o.strip() or "unknown"))
    rc, o = _cmd(["systemsetup", "-getremotelogin"])
    if rc == 0:
        out.append(("WARN" if ": on" in o.lower() else "PASS", "Remote Login (SSH)",
                    "SSH is on: use keys only and limit who can log in." if ": on" in o.lower() else "Off"))
    out += [c for c in run_linux("/") if c[1].startswith("SSH")]
    return out


def run_windows():
    out = []
    rc, o = _cmd(["netsh", "advfirewall", "show", "allprofiles", "state"])
    offs = o.upper().count("OFF")
    out.append(("PASS" if rc == 0 and offs == 0 else "FAIL", "Windows Firewall (all profiles)",
                "On for all profiles" if offs == 0 else f"{offs} profile(s) OFF. Turn the firewall on."))
    rc, o = _cmd(["reg", "query", r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", "/v", "fDenyTSConnections"])
    rdp_on = "0x0" in o
    if rdp_on:
        _, n = _cmd(["reg", "query", r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
                     "/v", "UserAuthentication"])
        nla = "0x1" in n
        out.append(("PASS" if nla else "FAIL", "Remote Desktop (RDP)",
                    "On, with Network Level Authentication" if nla else
                    "RDP is on WITHOUT Network Level Authentication. Enable NLA and never expose 3389 to the internet."))
    else:
        out.append(("PASS", "Remote Desktop (RDP)", "Off"))
    rc, o = _cmd(["powershell", "-NoProfile", "-Command",
                  "(Get-SmbServerConfiguration).EnableSMB1Protocol"], timeout=40)
    if rc == 0:
        out.append(("FAIL" if "True" in o else "PASS", "SMBv1", "SMBv1 is ON (WannaCry-era). Disable it."
                    if "True" in o else "Disabled"))
    rc, o = _cmd(["net", "user", "Guest"])
    if rc == 0:
        active = any(l.lower().startswith("account active") and "yes" in l.lower() for l in o.splitlines())
        out.append(("FAIL" if active else "PASS", "Guest account", "Guest is ACTIVE. Disable it." if active else "Disabled"))
    rc, o = _cmd(["net", "accounts"])
    if rc == 0:
        for l in o.splitlines():
            if l.lower().startswith("lockout threshold"):
                v = l.split(":")[-1].strip()
                ok = v.isdigit() and 0 < int(v) <= 10
                out.append(("PASS" if ok else "WARN", "Account lockout",
                            f"Locks after {v} bad passwords" if ok else
                            f"Lockout threshold is '{v}'. Set 5-10 to stop password guessing."))
    rc, o = _cmd(["powershell", "-NoProfile", "-Command",
                  "(Get-MpComputerStatus).RealTimeProtectionEnabled"], timeout=40)
    if rc == 0:
        out.append(("PASS" if "True" in o else "FAIL", "Microsoft Defender real-time protection",
                    "On" if "True" in o else "Off. Turn it on (unless another antivirus is installed)."))
    rc, o = _cmd(["auditpol", "/get", "/subcategory:Logon"])
    if rc == 0:
        ok = "Success and Failure" in o
        out.append(("PASS" if ok else "WARN", "Logon auditing",
                    "Success and Failure audited" if ok else
                    "Run: auditpol /set /subcategory:Logon /success:enable /failure:enable  (needed for detection)"))
    return out


def run_linux(root="/"):
    out = []
    j = lambda p: os.path.join(root, p.lstrip("/"))

    ssh = _sshd(j("/etc/ssh/sshd_config"))
    if ssh is None:
        out.append(("INFO", "SSH server config", "No /etc/ssh/sshd_config found (SSH server may not be installed)."))
    else:
        prl = ssh.get("permitrootlogin", "prohibit-password")
        out.append(("FAIL" if prl == "yes" else "PASS", "SSH root login",
                    "Set 'PermitRootLogin no' in sshd_config." if prl == "yes" else f"PermitRootLogin={prl}"))
        pa = ssh.get("passwordauthentication", "yes")
        out.append(("WARN" if pa == "yes" else "PASS", "SSH password login",
                    "Use SSH keys and set 'PasswordAuthentication no' to stop password guessing."
                    if pa == "yes" else "Password login disabled"))
        pe = ssh.get("permitemptypasswords", "no")
        out.append(("FAIL" if pe == "yes" else "PASS", "SSH empty passwords",
                    "Set 'PermitEmptyPasswords no'." if pe == "yes" else "OK"))
        mat = ssh.get("maxauthtries", "6")
        out.append(("WARN" if mat.isdigit() and int(mat) > 4 else "PASS", "SSH MaxAuthTries",
                    f"MaxAuthTries={mat}; 3-4 is better." if mat.isdigit() and int(mat) > 4 else f"MaxAuthTries={mat}"))

    for f, maxmode in (("/etc/shadow", 0o640), ("/etc/passwd", 0o644), ("/etc/sudoers", 0o440)):
        try:
            m = stat.S_IMODE(os.stat(j(f)).st_mode)
            bad = m & ~maxmode
            out.append(("FAIL" if bad else "PASS", f"Permissions {f}",
                        f"Mode {oct(m)} is too open; run: chmod {oct(maxmode)[2:]} {f}" if bad else oct(m)))
        except OSError:
            pass

    try:
        with open(j("/etc/passwd"), encoding="utf-8") as f:
            uid0 = [l.split(":")[0] for l in f if l.count(":") >= 3 and l.split(":")[2] == "0"]
        extra = [u for u in uid0 if u != "root"]
        out.append(("FAIL" if extra else "PASS", "Extra root (UID 0) accounts",
                    f"Unexpected UID 0 accounts: {', '.join(extra)}" if extra else "Only root has UID 0"))
    except OSError:
        pass

    if root == "/":
        fw = "unknown"
        if shutil.which("ufw"):
            r = subprocess.run(["ufw", "status"], capture_output=True, text=True)
            fw = "active" if "Status: active" in r.stdout else ("inactive" if r.returncode == 0 else "unknown (run as root)")
        elif shutil.which("firewall-cmd"):
            r = subprocess.run(["firewall-cmd", "--state"], capture_output=True, text=True)
            fw = "active" if "running" in r.stdout else "inactive"
        out.append(("PASS" if fw == "active" else "WARN", "Host firewall",
                    f"Firewall is {fw}." + ("" if fw == "active" else " Enable ufw/firewalld and allow only needed ports.")))
        has_f2b = shutil.which("fail2ban-client") is not None
        out.append(("PASS" if has_f2b else "INFO", "fail2ban",
                    "Installed" if has_f2b else "Optional: fail2ban or AttackGuard response.mode=auto can block guessers."))
        if shutil.which("ss"):
            r = subprocess.run(["ss", "-tlnH"], capture_output=True, text=True)
            risky = {"21": "FTP", "23": "Telnet", "3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis",
                     "27017": "MongoDB", "9200": "Elasticsearch", "11211": "Memcached", "2375": "Docker API"}
            for line in r.stdout.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                addr = parts[3]
                port = addr.rsplit(":", 1)[-1]
                public = not re.match(r"^(127\.|\[::1\]|localhost)", addr)
                if port in risky and public:
                    out.append(("WARN", f"{risky[port]} listening on {addr}",
                                f"{risky[port]} is reachable from the network. Bind it to 127.0.0.1 or firewall it."))
    return out
