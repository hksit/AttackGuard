"""Linux: Essential Eight (where it applies) + ASD 'Hardening Linux workstations and servers' checks.
collect() only reads; evaluate() turns the facts into checks (pure function, unit-tested)."""
from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
from datetime import date, datetime

from .model import Result

# Security support end dates (vendor standard support; paid extended support not counted). Review each release.
EOL = {
    "ubuntu": {"18.04": "2023-05-31", "20.04": "2025-05-31", "22.04": "2027-06-01", "24.04": "2029-05-31",
               "24.10": "2025-07-10", "25.04": "2026-01-15", "25.10": "2026-07-09", "26.04": "2031-05-31"},
    "debian": {"10": "2024-06-30", "11": "2026-08-31", "12": "2028-06-30", "13": "2030-06-30"},
    "rhel": {"7": "2024-06-30", "8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
    "centos": {"7": "2024-06-30", "8": "2021-12-31", "9": "2027-05-31", "10": "2030-01-01"},
    "amzn": {"2": "2026-06-30", "2023": "2029-06-30"},
}
EOL["rocky"] = EOL["almalinux"] = EOL["ol"] = EOL["rhel"]
LATEST = {"ubuntu": ["26.04", "24.04"], "debian": ["13", "12"], "rhel": ["10", "9"], "rocky": ["10", "9"],
          "almalinux": ["10", "9"], "ol": ["10", "9"], "amzn": ["2023"]}
SYSCTL = {  # ASD/ISM-aligned kernel settings: key -> (wanted, description)
    "kernel.randomize_va_space": ("2", "full address space layout randomisation"),
    "kernel.kptr_restrict": (("1", "2"), "hide kernel pointers"),
    "kernel.dmesg_restrict": ("1", "only root can read the kernel log"),
    "kernel.yama.ptrace_scope": (("1", "2", "3"), "restrict process debugging (ptrace)"),
    "fs.suid_dumpable": ("0", "no core dumps from setuid programs"),
    "fs.protected_hardlinks": ("1", "hardlink protection"),
    "fs.protected_symlinks": ("1", "symlink protection"),
    "net.ipv4.tcp_syncookies": ("1", "SYN flood protection"),
    "net.ipv4.conf.all.accept_redirects": ("0", "ignore ICMP redirects"),
    "net.ipv4.conf.default.accept_redirects": ("0", "ignore ICMP redirects (new interfaces)"),
    "net.ipv4.conf.all.send_redirects": ("0", "do not send ICMP redirects"),
    "net.ipv4.conf.all.accept_source_route": ("0", "drop source-routed packets"),
    "net.ipv4.conf.all.log_martians": ("1", "log impossible addresses"),
    "net.ipv4.icmp_echo_ignore_broadcasts": ("1", "ignore broadcast pings (smurf)"),
    "net.ipv6.conf.all.accept_redirects": ("0", "ignore IPv6 redirects"),
}
BACKUP_TOOLS = ["restic", "borg", "duplicity", "rsnapshot", "bacula-fd", "bareos-fd", "timeshift", "duplicati",
                "urbackupclientbackend", "veeamservice", "veeamagent", "kopia", "rclone", "dsmc", "cvd", "proxmox-backup-client"]
LOG_AGENTS = ["wazuh-agentd", "splunkd", "elastic-agent", "filebeat", "fluent-bit", "td-agent-bit", "google_cloud_ops_agent_engine",
              "amazon-cloudwatch-agent", "datadog-agent", "osqueryd", "vector", "promtail", "alloy", "nxlog", "syslog-ng"]
MFA_PAM = re.compile(r"pam_(google_authenticator|u2f|yubico|duo|oath|sss|radius|privacyidea)", re.I)


def sh(args, timeout=60):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""


def _read(p, default=""):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def _mtime_days(p, today):
    try:
        return (today - date.fromtimestamp(os.path.getmtime(p))).days
    except OSError:
        return None


def collect(today=None):
    today = today or date.today()
    f = {}
    osr = {}
    for line in _read("/etc/os-release").splitlines():
        k, _, v = line.partition("=")
        osr[k] = v.strip().strip('"')
    f["os"] = {"id": osr.get("ID", ""), "like": osr.get("ID_LIKE", ""), "version": osr.get("VERSION_ID", ""),
               "name": osr.get("PRETTY_NAME", "Linux"), "hostname": os.uname().nodename, "kernel": os.uname().release}
    rc, out = sh(["systemctl", "get-default"])
    f["graphical"] = "graphical" in out
    # ---------------- packages / updates
    if shutil.which("apt-get"):
        f["pkg"] = "apt"
        rc, out = sh(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], 180)
        inst = [l for l in out.splitlines() if l.startswith("Inst ")]
        f["pending_total"] = len(inst)
        f["pending_security"] = len([l for l in inst if "-security" in l or "esm" in l])
        f["cache_age_days"] = _mtime_days("/var/lib/apt/periodic/update-success-stamp", today) \
            if os.path.exists("/var/lib/apt/periodic/update-success-stamp") else _mtime_days("/var/lib/apt/lists", today)
        f["last_pkg_change_days"] = _mtime_days("/var/lib/dpkg/status", today)
        conf = "\n".join(_read(p) for p in glob.glob("/etc/apt/apt.conf.d/*"))
        f["auto_updates"] = bool(re.search(r'APT::Periodic::Unattended-Upgrade\s+"1"', conf)) and bool(
            shutil.which("unattended-upgrade") or os.path.exists("/usr/bin/unattended-upgrade"))
    elif shutil.which("dnf") or shutil.which("yum"):
        f["pkg"] = "dnf"
        tool = "dnf" if shutil.which("dnf") else "yum"
        rc, out = sh([tool, "-q", "--cacheonly", "check-update"], 180)
        f["pending_total"] = len([l for l in out.splitlines() if re.match(r"^\S+\.\S+\s+\S+\s+\S+", l)])
        rc, out = sh([tool, "-q", "--cacheonly", "updateinfo", "list", "--security"], 180)
        f["pending_security"] = len([l for l in out.splitlines() if l.strip() and not l.startswith(("Last", "Updating"))])
        f["cache_age_days"] = min([d for d in (_mtime_days(p, today) for p in glob.glob("/var/cache/dnf/*")) if d is not None] or [None]) \
            if glob.glob("/var/cache/dnf/*") else None
        f["last_pkg_change_days"] = min([d for d in (_mtime_days(p, today) for p in ("/var/lib/rpm", "/usr/lib/sysimage/rpm")) if d is not None] or [None])
        en = [sh(["systemctl", "is-enabled", t])[1].strip() for t in ("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer")]
        f["auto_updates"] = "enabled" in en
    else:
        f["pkg"] = "unknown"
    f["reboot_required"] = os.path.exists("/var/run/reboot-required")
    kernels = sorted(glob.glob("/boot/vmlinuz-*"), key=os.path.getmtime)
    f["newest_kernel"] = os.path.basename(kernels[-1]).replace("vmlinuz-", "") if kernels else None
    # ---------------- application control / MAC
    f["selinux"] = _read("/sys/fs/selinux/enforce").strip() if os.path.exists("/sys/fs/selinux/enforce") else None
    f["apparmor"] = _read("/sys/module/apparmor/parameters/enabled").strip() == "Y"
    prof = _read("/sys/kernel/security/apparmor/profiles")
    f["apparmor_enforce"] = prof.count("(enforce)")
    f["apparmor_complain"] = prof.count("(complain)")
    f["fapolicyd"] = sh(["systemctl", "is-active", "fapolicyd"])[1].strip() == "active"
    mounts = {}
    for line in _read("/proc/mounts").splitlines():
        p = line.split()
        if len(p) >= 4:
            mounts[p[1]] = p[3].split(",")
    f["mounts"] = {m: mounts.get(m) for m in ("/tmp", "/var/tmp", "/dev/shm", "/home")}
    # ---------------- accounts
    passwd = [l.split(":") for l in _read("/etc/passwd").splitlines() if l.count(":") >= 6]
    shadow = {l.split(":")[0]: l.split(":")[1] for l in _read("/etc/shadow").splitlines() if l.count(":") >= 2}
    f["shadow_readable"] = bool(shadow)
    f["uid0"] = [p[0] for p in passwd if p[2] == "0"]
    f["empty_pw"] = [u for u, h in shadow.items() if h == ""]
    f["root_locked"] = shadow.get("root", "!").startswith(("!", "*")) if shadow else None
    groups = {l.split(":")[0]: l.split(":")[3].split(",") for l in _read("/etc/group").splitlines() if l.count(":") >= 3}
    f["admins"] = sorted({u for g in ("sudo", "wheel", "admin") for u in groups.get(g, []) if u})
    sud = _read("/etc/sudoers") + "\n".join(_read(p) for p in glob.glob("/etc/sudoers.d/*"))
    f["nopasswd"] = [l.strip() for l in sud.splitlines() if "NOPASSWD" in l and not l.strip().startswith("#")]
    login_users = [p[0] for p in passwd if int(p[2] or 0) >= 1000 and not p[6].endswith(("nologin", "false"))
                   and not shadow.get(p[0], "").startswith(("!", "*"))]
    stale = []
    if shutil.which("lastlog"):
        rc, out = sh(["lastlog", "-b", "45"])
        never_or_old = {l.split()[0] for l in out.splitlines()[1:] if l.strip()}
        stale = [u for u in login_users if u in never_or_old]
    f["stale_users"] = stale
    f["su_restricted"] = bool(re.search(r"^\s*auth\s+required\s+pam_wheel\.so", _read("/etc/pam.d/su"), re.M))
    # ---------------- SSH
    rc, out = sh(["sshd", "-T"]) if shutil.which("sshd") else (-1, "")
    ssh = {}
    if rc == 0:
        for line in out.splitlines():
            k, _, v = line.partition(" ")
            ssh[k.lower()] = v.strip().lower()
    else:
        for path in ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
            for line in _read(path).splitlines():
                line = line.split("#", 1)[0].strip()
                if line and not line.lower().startswith("match"):
                    k, _, v = line.partition(" ")
                    ssh.setdefault(k.lower(), v.strip().lower())
    f["ssh_installed"] = os.path.exists("/etc/ssh/sshd_config")
    f["ssh"] = ssh
    f["ssh_pam_mfa"] = bool(MFA_PAM.search(_read("/etc/pam.d/sshd")))
    # ---------------- logging
    f["auditd"] = sh(["systemctl", "is-active", "auditd"])[1].strip() == "active"
    rc, out = sh(["auditctl", "-l"]) if shutil.which("auditctl") else (-1, "")
    f["audit_rules"] = out.splitlines() if rc == 0 else []
    rs = "\n".join(_read(p) for p in ["/etc/rsyslog.conf"] + glob.glob("/etc/rsyslog.d/*.conf") + glob.glob("/etc/syslog-ng/*.conf"))
    f["remote_syslog"] = bool(re.search(r'^\s*[^#\n]*(@@?[\w.\-\[\]:]+|omfwd|destination\s+\w+\s*\{\s*(network|tcp|udp|syslog))', rs, re.M))
    f["journal_upload"] = sh(["systemctl", "is-active", "systemd-journal-upload"])[1].strip() == "active"
    rc, out = sh(["ps", "-eo", "comm="])
    procs = set(out.split())
    f["log_agents"] = sorted(a for a in LOG_AGENTS if a in procs or a[:15] in procs)
    f["journal_persistent"] = os.path.isdir("/var/log/journal")
    # ---------------- kernel / network
    f["sysctl"] = {k: _read("/proc/sys/" + k.replace(".", "/")).strip() or None for k in SYSCTL}
    fw = "none"
    if shutil.which("ufw") and "Status: active" in sh(["ufw", "status"])[1]:
        fw = "ufw"
    elif sh(["systemctl", "is-active", "firewalld"])[1].strip() == "active":
        fw = "firewalld"
    elif shutil.which("nft") and len(sh(["nft", "list", "ruleset"])[1].splitlines()) > 5:
        fw = "nftables"
    elif shutil.which("iptables") and len([l for l in sh(["iptables", "-S"])[1].splitlines() if l.startswith("-A")]) > 0:
        fw = "iptables"
    f["firewall"] = fw
    rc, out = sh(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    f["time_sync"] = out.strip() == "yes" if rc == 0 else None
    rc, out = sh(["lsblk", "-rno", "TYPE"])
    f["disk_crypt"] = "crypt" in out.split() if rc == 0 else None
    # ---------------- backups
    found = [t for t in BACKUP_TOOLS if shutil.which(t)]
    cron = "\n".join(_read(p) for p in ["/etc/crontab"] + glob.glob("/etc/cron.d/*") + glob.glob("/var/spool/cron/crontabs/*")
                     + glob.glob("/var/spool/cron/*") + glob.glob("/etc/systemd/system/*.timer") + glob.glob("/etc/systemd/system/*.service"))
    f["backup_tools"] = found
    f["backup_scheduled"] = [t for t in BACKUP_TOOLS if t in cron]
    # ---------------- browsers (workstations)
    f["browsers"] = [b for b in ("firefox", "google-chrome", "chromium", "chromium-browser", "microsoft-edge", "brave-browser") if shutil.which(b)]
    pol = [p for p in glob.glob("/etc/firefox/policies/policies.json") + glob.glob("/usr/lib*/firefox*/distribution/policies.json")
           + glob.glob("/etc/opt/chrome/policies/managed/*.json") + glob.glob("/etc/chromium/policies/managed/*.json")
           + glob.glob("/etc/opt/edge/policies/managed/*.json")]
    f["browser_policies"] = pol
    f["browser_adblock"] = any(re.search(r"uBlock|ddkjiahejlhfcafbddmgiahcphecmpfh|cjpalhdlnbpafiamejdnhcphjbkeiagm", _read(p)) for p in pol)
    f["java"] = bool(shutil.which("java"))
    return f


def evaluate(f, today=None):
    today = today or date.today()
    o = f.get("os") or {}
    role = "workstation" if f.get("graphical") else "server"
    R = Result("linux", o.get("hostname", ""), role, datetime.now().isoformat(timespec="seconds"))
    dist = o.get("id", "")
    ver = o.get("version", "")
    table = EOL.get(dist)
    key = ver if table and ver in table else (ver.split(".")[0] if table else None)
    end = table.get(key) if table and key else None
    if end:
        left = (date.fromisoformat(end) - today).days
        st = "FAIL" if left < 0 else ("WARN" if left < 120 else "PASS")
        R.add("E8-OS-SUPPORTED", "patch_os", 1, "Operating system still gets security updates", st,
              f"{o.get('name')}: standard security support {'ended' if left < 0 else 'until'} {end}.",
              "" if st == "PASS" else "Upgrade to a supported release (or buy extended support such as Ubuntu Pro / RHEL ELS while you upgrade).",
              ref="linux")
    else:
        R.add("E8-OS-SUPPORTED", "patch_os", 1, "Operating system still gets security updates", "WARN",
              f"{o.get('name')} is not in AttackGuard's support table.", "Check the vendor's end-of-life date.", ref="linux")
    latest = LATEST.get(dist)
    if latest:
        ok = key in latest
        R.add("E8-OS-LATEST", "patch_os", 3, "Latest or previous release of the operating system", "PASS" if ok else "FAIL",
              f"{o.get('name')} (latest releases: {', '.join(latest)})", "" if ok else "Plan an upgrade to a current release.")
    sec = f.get("pending_security")
    last = f.get("last_pkg_change_days")
    if f.get("pkg") in ("apt", "dnf") and sec is not None:
        if sec == 0:
            R.add("E8-OS-PATCHED", "patch_os", 1, "No outstanding security updates", "PASS",
                  f"0 security updates pending ({f.get('pending_total', 0)} other updates). Package list is "
                  f"{f.get('cache_age_days')} days old.")
        else:
            st = "FAIL" if last is None or last > 31 else "WARN"
            R.add("E8-OS-PATCHED", "patch_os", 1, "No outstanding security updates", st,
                  f"{sec} security updates waiting; packages last changed {last} days ago.",
                  "Install them now: sudo apt-get update && sudo apt-get upgrade   (or: sudo dnf upgrade --security). "
                  "Internet-facing servers: within 2 weeks, or 48 hours if exploited.")
        if (f.get("cache_age_days") or 0) > 7:
            R.add("E8-OS-CACHE", "patch_os", 1, "Update list refreshed recently (daily scan)", "WARN",
                  f"Package lists are {f.get('cache_age_days')} days old, so new patches may not be visible.",
                  "Run apt-get update / dnf makecache daily (automatic updates do this).")
    R.add("E8-OS-AUTOUPDATE", "patch_os", 1, "Automatic security updates enabled", "PASS" if f.get("auto_updates") else "WARN",
          "unattended-upgrades / dnf-automatic is on." if f.get("auto_updates") else "Automatic security updates are not configured.",
          "" if f.get("auto_updates") else "Enable unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL family).",
          fix_id="" if f.get("auto_updates") else "LNX-AUTOUPDATE")
    newest, running = f.get("newest_kernel"), o.get("kernel")
    if f.get("reboot_required") or (newest and running and newest != running):
        R.add("E8-OS-REBOOT", "patch_os", 1, "Patched kernel/libraries are running (no reboot pending)", "WARN",
              f"Running kernel {running}, newest installed {newest}. Reboot required: {f.get('reboot_required')}",
              "Reboot in the next maintenance window so patches take effect.")
    R.add("E8-OS-SCAN", "patch_os", 1, "Vulnerability scanner runs at least fortnightly (daily for internet-facing)", "MANUAL", "",
          "Use a vulnerability scanner (e.g. OpenVAS/Greenbone, Tenable, Qualys, Wazuh vulnerability detection).")
    # ---------------- patch applications
    R.add("E8-APP-PATCHED", "patch_apps", 1, "Applications from the package manager are patched", "PASS" if not sec else "FAIL",
          f"{f.get('pending_total', 0)} package updates pending ({sec or 0} security).",
          "" if not sec else "Install pending updates.")
    R.add("E8-APP-OTHER", "patch_apps", 2, "Software installed outside the package manager is patched monthly", "MANUAL", "",
          "Track and patch containers, snaps, language packages (pip/npm) and vendor installs (e.g. with Trivy or your scanner).")
    # ---------------- MFA
    ssh = f.get("ssh") or {}
    if f.get("ssh_installed"):
        am = ssh.get("authenticationmethods", "any")
        mfa = ("," in am and am != "any") or f.get("ssh_pam_mfa")
        R.add("E8-MFA-SSH", "mfa", 2, "MFA required for SSH logins", "PASS" if mfa else "FAIL",
              f"AuthenticationMethods={am}; MFA PAM module: {f.get('ssh_pam_mfa')}",
              "" if mfa else "Require keys + a second factor (FIDO2 sk-ssh keys, or pam_u2f/Duo) e.g. AuthenticationMethods publickey,keyboard-interactive.")
    R.add("E8-MFA-ONLINE", "mfa", 1, "MFA for online services and remote access (VPN, cloud console, email)", "MANUAL", "",
          "Turn on MFA everywhere; use phishing-resistant MFA (FIDO2 / passkeys) for ML2+.")
    # ---------------- admin
    extra0 = [u for u in f.get("uid0", []) if u != "root"]
    R.add("E8-ADM-UID0", "admin", 1, "Only root has UID 0", "FAIL" if extra0 else "PASS",
          ("Extra UID 0 accounts: " + ", ".join(extra0)) if extra0 else "OK", "Remove or renumber these accounts." if extra0 else "")
    adm = f.get("admins") or []
    R.add("E8-ADM-COUNT", "admin", 1, "Few administrators (sudo/wheel members validated)", "PASS" if len(adm) <= 3 else "WARN",
          f"{len(adm)} admin users: {', '.join(adm[:10]) or 'none'}", "Remove users who do not need admin rights." if len(adm) > 3 else "")
    np = f.get("nopasswd") or []
    R.add("E8-ADM-NOPASSWD", "admin", 1, "sudo asks for a password (no NOPASSWD rules)", "WARN" if np else "PASS",
          ("NOPASSWD rules: " + " | ".join(np[:5])) if np else "None", "Remove NOPASSWD except for narrowly scoped automation." if np else "")
    if f.get("ssh_installed"):
        prl = ssh.get("permitrootlogin", "prohibit-password")
        R.add("E8-ADM-ROOTSSH", "admin", 1, "Root cannot log in over SSH", "PASS" if prl == "no" else ("FAIL" if prl == "yes" else "WARN"),
              f"PermitRootLogin={prl}", "" if prl == "no" else "Set PermitRootLogin no and use sudo from named accounts.",
              fix_id="" if prl == "no" else "LNX-SSH")
    stale = f.get("stale_users") or []
    R.add("E8-ADM-INACTIVE", "admin", 2, "Accounts disabled after 45 days of inactivity", "WARN" if stale else "PASS",
          ("Not used for 45+ days: " + ", ".join(stale)) if stale else "No stale login accounts.",
          "Lock unused accounts: sudo usermod -L <user>" if stale else "")
    if f.get("shadow_readable"):
        ep = f.get("empty_pw") or []
        R.add("LNX-EMPTYPW", "os_hardening", None, "No accounts with empty passwords", "FAIL" if ep else "PASS",
              ", ".join(ep) or "OK", "Lock them: sudo passwd -l <user>" if ep else "", ref="linux")
    R.add("LNX-SU", "os_hardening", None, "'su' restricted to the wheel/sudo group", "PASS" if f.get("su_restricted") else "WARN",
          f"pam_wheel required: {f.get('su_restricted')}", "" if f.get("su_restricted") else "Enable 'auth required pam_wheel.so' in /etc/pam.d/su.",
          ref="linux")
    # ---------------- application control
    se = f.get("selinux")
    mac = "SELinux enforcing" if se == "1" else ("AppArmor" if f.get("apparmor") and f.get("apparmor_enforce") else None)
    m = f.get("mounts") or {}
    noexec = [p for p in ("/tmp", "/var/tmp", "/dev/shm") if m.get(p) and "noexec" in m[p]]
    if f.get("fapolicyd"):
        R.add("E8-AC-ENABLED", "app_control", 1, "Application control (allowlisting) enforced", "PASS", "fapolicyd is active.")
    else:
        R.add("E8-AC-ENABLED", "app_control", 1 if role == "workstation" else 2, "Application control (allowlisting) enforced",
              "WARN" if mac else "FAIL",
              f"fapolicyd: off; {mac or 'no SELinux/AppArmor enforcement'}; noexec on: {', '.join(noexec) or 'none'}",
              "Use fapolicyd (RHEL family) or an allowlisting tool; at minimum keep SELinux/AppArmor enforcing and mount /tmp, /var/tmp, /dev/shm noexec.")
    R.add("LNX-MAC", "os_hardening", None, "SELinux or AppArmor enforcing", "PASS" if mac else "FAIL",
          mac or f"SELinux={se}, AppArmor enabled={f.get('apparmor')} ({f.get('apparmor_enforce')} enforce, {f.get('apparmor_complain')} complain)",
          "" if mac else "Enable SELinux in enforcing mode (RHEL family) or AppArmor (Debian/Ubuntu/SUSE).", ref="linux")
    miss = [p for p in ("/tmp", "/var/tmp", "/dev/shm") if not (m.get(p) and "noexec" in m[p])]
    R.add("LNX-NOEXEC", "app_control", 1 if role == "workstation" else 3, "User-writable temp folders cannot run programs (noexec)",
          "PASS" if not miss else "WARN", ("Missing noexec: " + ", ".join(miss)) if miss else "noexec set.",
          "Mount /tmp, /var/tmp and /dev/shm with nodev,nosuid,noexec." if miss else "", fix_id="LNX-SHM" if "/dev/shm" in miss else "")
    # ---------------- macros: not applicable
    R.add("E8-MAC-OFFICE", "macros", 1, "Microsoft Office macros restricted", "NA", "Microsoft Office does not run on Linux.")
    # ---------------- user application hardening
    if f.get("browsers"):
        R.add("E8-UAH-BROWSERPOLICY", "app_hardening", 1, "Browsers managed by policy (users cannot change security settings)",
              "PASS" if f.get("browser_policies") else "FAIL", ", ".join(f.get("browser_policies") or []) or "No browser policy files.",
              "Deploy Firefox policies.json / Chrome managed policies." if not f.get("browser_policies") else "")
        R.add("E8-UAH-ADS", "app_hardening", 1, "Browsers block web advertisements", "PASS" if f.get("browser_adblock") else "FAIL",
              "Ad blocker forced by policy." if f.get("browser_adblock") else "No ad blocker forced by policy.",
              "" if f.get("browser_adblock") else "Force-install uBlock Origin via browser policy.")
        R.add("E8-UAH-JAVA", "app_hardening", 1, "Browsers do not run Java from the internet", "PASS",
              "Modern browsers do not run Java applets." + (" A Java runtime is installed." if f.get("java") else ""))
    else:
        R.add("E8-UAH-BROWSER", "app_hardening", 1, "Web browser hardening", "NA", "No web browser installed (server).")
    rules = f.get("audit_rules") or []
    execve = any("execve" in r for r in rules)
    R.add("E8-UAH-CMDLINE", "app_hardening", 2, "Program execution (command lines) is logged", "PASS" if f.get("auditd") and execve else "FAIL",
          f"auditd active: {f.get('auditd')}; execve rule: {execve}; {len(rules)} audit rules.",
          "" if f.get("auditd") and execve else "Install auditd and add execve rules (attackguard harden --fix LNX-AUDIT).",
          fix_id="" if f.get("auditd") and execve else "LNX-AUDIT")
    central = f.get("remote_syslog") or f.get("journal_upload") or bool(f.get("log_agents"))
    R.add("E8-UAH-CENTRAL", "app_hardening", 2, "Logs sent to a central log server / SIEM", "PASS" if central else "FAIL",
          f"remote syslog: {f.get('remote_syslog')}; journal-upload: {f.get('journal_upload')}; agents: {', '.join(f.get('log_agents') or []) or 'none'}",
          "" if central else "Forward logs with rsyslog/journal-upload or an agent (Wazuh, Elastic, Splunk).")
    # ---------------- backups
    bt, bs = f.get("backup_tools") or [], f.get("backup_scheduled") or []
    R.add("E8-BAK-PERFORMED", "backups", 1, "Backups are being performed", "PASS" if bs else ("WARN" if bt else "MANUAL"),
          f"Backup tools: {', '.join(bt) or 'none'}; scheduled: {', '.join(bs) or 'none found'}",
          "" if bs else "Schedule daily backups (e.g. restic or borg to separate, immutable storage) or confirm a platform backup (snapshots).")
    R.add("E8-BAK-RESTORE", "backups", 1, "Restores are tested", "MANUAL", "", "Test restoring at least once a year.")
    R.add("E8-BAK-ACCESS", "backups", 1, "Backups cannot be changed or deleted by normal users", "MANUAL", "",
          "Store backups in a separate account/system; use append-only or object-lock storage.")
    R.add("E8-BAK-IMMUTABLE", "backups", 3, "Backup admins cannot delete backups during retention", "MANUAL", "", "Use immutable backup storage.")
    # ---------------- ASD Linux hardening extras
    if f.get("ssh_installed"):
        pa = ssh.get("passwordauthentication", "yes")
        R.add("LNX-SSH-PASSWORD", "os_hardening", None, "SSH password logins disabled (keys only)", "PASS" if pa == "no" else "WARN",
              f"PasswordAuthentication={pa}", "" if pa == "no" else "Set PasswordAuthentication no once every admin uses SSH keys.", ref="linux")
        weak = []
        if ssh.get("permitemptypasswords", "no") != "no":
            weak.append("PermitEmptyPasswords")
        mat = ssh.get("maxauthtries", "6")
        if mat.isdigit() and int(mat) > 4:
            weak.append(f"MaxAuthTries={mat}")
        if ssh.get("x11forwarding", "no") == "yes":
            weak.append("X11Forwarding=yes")
        lg = ssh.get("logingracetime", "120")
        if lg.isdigit() and int(lg) > 60:
            weak.append(f"LoginGraceTime={lg}")
        R.add("LNX-SSH-SETTINGS", "os_hardening", None, "SSH server settings hardened", "WARN" if weak else "PASS",
              ", ".join(weak) or "OK", "Apply: attackguard harden --fix LNX-SSH" if weak else "", fix_id="LNX-SSH" if weak else "", ref="linux")
    bad = []
    sc = f.get("sysctl") or {}
    for k, (want, desc) in SYSCTL.items():
        v = sc.get(k)
        if v is None:
            continue
        if (v not in want) if isinstance(want, tuple) else (v != want):
            bad.append(f"{k}={v} ({desc})")
    R.add("LNX-SYSCTL", "os_hardening", None, "Kernel security settings (sysctl)", "WARN" if bad else "PASS",
          "; ".join(bad[:8]) or "All recommended values set.", "Apply: attackguard harden --fix LNX-SYSCTL" if bad else "",
          fix_id="LNX-SYSCTL" if bad else "", ref="linux")
    fw = f.get("firewall")
    R.add("LNX-FIREWALL", "os_hardening", None, "Host firewall active", "PASS" if fw != "none" else "FAIL", f"Firewall: {fw}",
          "" if fw != "none" else "Enable ufw or firewalld and allow only needed ports.", ref="linux")
    R.add("LNX-AUDITD", "os_hardening", None, "auditd running", "PASS" if f.get("auditd") else "FAIL", f"auditd active: {f.get('auditd')}",
          "" if f.get("auditd") else "Install and enable auditd.", fix_id="" if f.get("auditd") else "LNX-AUDIT", ref="linux")
    if f.get("time_sync") is not None:
        R.add("LNX-TIME", "os_hardening", None, "Clock synchronised (needed for reliable logs)", "PASS" if f.get("time_sync") else "WARN",
              f"NTP synchronised: {f.get('time_sync')}", "" if f.get("time_sync") else "Enable chrony or systemd-timesyncd.", ref="linux")
    if f.get("disk_crypt") is not None and role == "workstation":
        R.add("LNX-DISKCRYPT", "os_hardening", None, "Disk encryption on (laptops/workstations)", "PASS" if f.get("disk_crypt") else "FAIL",
              f"LUKS volume present: {f.get('disk_crypt')}", "" if f.get("disk_crypt") else "Use LUKS full-disk encryption.", ref="linux")
    R.add("LNX-JOURNAL", "os_hardening", None, "System journal kept on disk", "PASS" if f.get("journal_persistent") else "WARN",
          f"/var/log/journal exists: {f.get('journal_persistent')}",
          "" if f.get("journal_persistent") else "sudo mkdir -p /var/log/journal && sudo systemctl restart systemd-journald", ref="linux")
    return R


def run():
    return evaluate(collect())
