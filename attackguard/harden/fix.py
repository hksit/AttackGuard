"""Automatic hardening fixes, each with an undo record.

Every fix is opt-in: `attackguard harden --fix ID[,ID...]`, or `--fix safe` for the low-risk set.
Before changing anything AttackGuard saves the old value; `attackguard harden --undo` puts it back.
Risk levels:
  safe      no expected impact on users or applications
  moderate  can affect old software or remote access; test on one machine first
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime

from .linux import SYSCTL


class FixError(Exception):
    pass


def _run(args, check=True, timeout=300):
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise FixError(f"{' '.join(args)} failed: {(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout


# ------------------------------------------------------------------ actions with undo
class Journal:
    def __init__(self):
        self.actions = []

    # --- Windows registry
    def reg(self, path, name, value, kind="dword"):
        import winreg  # noqa: only on Windows
        hive_name, sub = path.split("\\", 1)
        hive = {"HKLM": winreg.HKEY_LOCAL_MACHINE}[hive_name]
        t = {"dword": winreg.REG_DWORD, "sz": winreg.REG_SZ}[kind]
        prev = None
        try:
            with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                prev = list(winreg.QueryValueEx(k, name))
        except OSError:
            prev = None
        with winreg.CreateKeyEx(hive, sub, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
            winreg.SetValueEx(k, name, 0, t, value)
        self.actions.append({"type": "reg", "path": path, "name": name, "prev": prev})

    # --- files
    def write_file(self, path, content, mode=0o644):
        prev = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                prev = fh.read()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(path, mode)
        self.actions.append({"type": "file", "path": path, "prev": prev})

    # --- commands
    def cmd(self, do, undo=None, check=True):
        _run(do, check=check)
        self.actions.append({"type": "cmd", "do": do, "undo": undo})


def undo_actions(actions):
    msgs = []
    for a in reversed(actions):
        try:
            if a["type"] == "reg":
                import winreg
                hive_name, sub = a["path"].split("\\", 1)
                with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
                    if a["prev"] is None:
                        try:
                            winreg.DeleteValue(k, a["name"])
                        except OSError:
                            pass
                    else:
                        winreg.SetValueEx(k, a["name"], 0, a["prev"][1], a["prev"][0])
            elif a["type"] == "file":
                if a["prev"] is None:
                    if os.path.exists(a["path"]):
                        os.remove(a["path"])
                else:
                    with open(a["path"], "w", encoding="utf-8") as f:
                        f.write(a["prev"])
            elif a["type"] == "cmd" and a.get("undo"):
                for u in a["undo"] if isinstance(a["undo"][0], list) else [a["undo"]]:
                    _run(u, check=False)
            msgs.append(f"restored {a.get('path') or ' '.join(a.get('do', []))[:80]} {a.get('name', '')}".strip())
        except Exception as e:  # keep going; report what could not be restored
            msgs.append(f"COULD NOT restore {a}: {e}")
    return msgs


def _ps(cmd):
    return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd]


# ------------------------------------------------------------------ Windows fixes
def win_simple(settings):
    def f(j):
        for path, name, val in settings:
            j.reg(path, name, val)
    return f


SYS = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"


def win_pslog(j):
    p = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
    j.reg(p + r"\ScriptBlockLogging", "EnableScriptBlockLogging", 1)
    j.reg(p + r"\ModuleLogging", "EnableModuleLogging", 1)
    j.reg(p + r"\ModuleLogging\ModuleNames", "*", "*", "sz")


def win_cmdline(j):
    j.reg(SYS + r"\Audit", "ProcessCreationIncludeCmdLine_Enabled", 1)
    j.cmd(["auditpol", "/set", "/subcategory:Process Creation", "/success:enable"],
          ["auditpol", "/set", "/subcategory:Process Creation", "/success:disable"])


def win_auditpol(j):
    backup = os.path.join(os.environ.get("ProgramData", "C:\\ProgramData"), "AttackGuard", "auditpol-before.csv")
    _run(["auditpol", "/backup", f"/file:{backup}"])
    for sub, fail in (("Logon", True), ("Account Lockout", True), ("User Account Management", True),
                      ("Security Group Management", False), ("Audit Policy Change", True), ("Sensitive Privilege Use", True),
                      ("Process Creation", False), ("Other Logon/Logoff Events", True)):
        args = ["auditpol", "/set", f"/subcategory:{sub}", "/success:enable"] + (["/failure:enable"] if fail else [])
        _run(args, check=False)
    j.actions.append({"type": "cmd", "do": ["auditpol", "/set", "..."], "undo": ["auditpol", "/restore", f"/file:{backup}"]})


def win_asr(j):
    from .windows import ASR
    out = _run(_ps("(Get-MpPreference).AttackSurfaceReductionRules_Ids"), check=False).lower()
    added = [g for g in ASR.values() if g not in out]
    if not added:
        return
    ids = ",".join(added)
    j.cmd(_ps(f"Add-MpPreference -AttackSurfaceReductionRules_Ids {ids} -AttackSurfaceReductionRules_Actions "
              + ",".join(["AuditMode"] * len(added))),
          _ps(f"Remove-MpPreference -AttackSurfaceReductionRules_Ids {ids}"))


def win_logsize(j):
    out = _run(["wevtutil", "gl", "Security"])
    prev = next((l.split(":")[1].strip() for l in out.splitlines() if "maxSize" in l), "20971520")
    j.cmd(["wevtutil", "sl", "Security", "/ms:1073741824"], ["wevtutil", "sl", "Security", f"/ms:{prev}"])


def win_accounts(j):
    out = _run(["net", "accounts"])
    vals = {}
    for l in out.splitlines():
        if ":" in l:
            k, v = l.split(":", 1)
            vals[k.strip()] = v.strip().split()[0] if v.strip() else ""
    undo = ["net", "accounts", f"/minpwlen:{vals.get('Minimum password length', '0')}",
            f"/lockoutthreshold:{0 if vals.get('Lockout threshold', 'Never') == 'Never' else vals.get('Lockout threshold')}"]
    j.cmd(["net", "accounts", "/minpwlen:15", "/lockoutthreshold:5", "/lockoutwindow:15", "/lockoutduration:15"], undo)


def win_feature_off(name):
    def f(j):
        j.cmd(_ps(f"Disable-WindowsOptionalFeature -Online -FeatureName {name} -NoRestart"),
              _ps(f"Enable-WindowsOptionalFeature -Online -FeatureName {name} -NoRestart"), check=False)
    return f


def win_defender(j):
    j.cmd(_ps("Set-MpPreference -PUAProtection Enabled -EnableNetworkProtection AuditMode"),
          _ps("Set-MpPreference -PUAProtection Disabled -EnableNetworkProtection Disabled"))


def win_firewall(j):
    j.cmd(_ps("Set-NetFirewallProfile -All -Enabled True"), None)


# ------------------------------------------------------------------ Linux fixes
SYSCTL_FILE = "/etc/sysctl.d/60-attackguard-asd.conf"


def lnx_sysctl(j):
    lines = ["# Written by AttackGuard (ASD hardening). Undo: attackguard harden --undo"]
    prev = {}
    for k, (want, desc) in SYSCTL.items():
        p = "/proc/sys/" + k.replace(".", "/")
        if not os.path.exists(p):
            continue
        prev[k] = open(p).read().strip()
        v = want[0] if isinstance(want, tuple) else want
        lines.append(f"# {desc}")  # sysctl.conf does not allow comments after a value
        lines.append(f"{k} = {v}")
    j.write_file(SYSCTL_FILE, "\n".join(lines) + "\n")
    _run(["sysctl", "-p", SYSCTL_FILE], check=False)
    j.actions.append({"type": "cmd", "do": ["sysctl"], "undo": [["sysctl", "-w", f"{k}={v}"] for k, v in prev.items()]})


SSH_FILE = "/etc/ssh/sshd_config.d/60-attackguard-asd.conf"


def lnx_ssh(j):
    main = open("/etc/ssh/sshd_config", encoding="utf-8").read()
    if "sshd_config.d" not in main:
        raise FixError("sshd_config has no 'Include /etc/ssh/sshd_config.d/*.conf' line; add the settings by hand")
    settings = ["MaxAuthTries 4", "PermitEmptyPasswords no", "X11Forwarding no", "LoginGraceTime 60"]
    # only stop root logins if another admin user exists, so nobody is locked out
    groups = {l.split(":")[0]: l.split(":")[3].split(",") for l in open("/etc/group") if l.count(":") >= 3}
    admins = [u for g in ("sudo", "wheel", "admin") for u in groups.get(g, []) if u and u != "root"]
    if admins:
        settings.insert(0, "PermitRootLogin no")
    j.write_file(SSH_FILE, "# Written by AttackGuard (ASD hardening). Undo: attackguard harden --undo\n" + "\n".join(settings) + "\n")
    r = subprocess.run(["sshd", "-t"], capture_output=True, text=True)
    if r.returncode != 0:
        undo_actions(j.actions[-1:])
        j.actions.pop()
        raise FixError(f"sshd rejected the settings, nothing changed: {r.stderr.strip()[:200]}")
    for svc in ("ssh", "sshd"):
        if subprocess.run(["systemctl", "reload", svc], capture_output=True).returncode == 0:
            break
    j.actions.append({"type": "cmd", "do": ["reload sshd"], "undo": [["systemctl", "reload", "ssh"], ["systemctl", "reload", "sshd"]]})
    if not admins:
        print("  note: PermitRootLogin left unchanged because no other admin (sudo/wheel) user exists.")


AUDIT_FILE = "/etc/audit/rules.d/60-attackguard.rules"
AUDIT_RULES = """## Written by AttackGuard (ASD / Essential Eight logging). Undo: attackguard harden --undo
-a always,exit -F arch=b64 -S execve -F key=exec
-a always,exit -F arch=b32 -S execve -F key=exec
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /etc/sudoers.d/ -p wa -k privilege
-w /etc/ssh/sshd_config -p wa -k sshd
-w /var/log/ -p wa -k logs-tamper
"""


def lnx_audit(j):
    if not shutil.which("auditctl"):
        if shutil.which("apt-get"):
            j.cmd(["apt-get", "install", "-y", "auditd"], ["apt-get", "remove", "-y", "auditd"])
        elif shutil.which("dnf"):
            j.cmd(["dnf", "install", "-y", "audit"], None)
        else:
            raise FixError("install auditd with your package manager first")
    j.write_file(AUDIT_FILE, AUDIT_RULES, 0o640)
    j.cmd(["systemctl", "enable", "--now", "auditd"], None, check=False)
    j.cmd(["augenrules", "--load"], ["augenrules", "--load"], check=False)


def lnx_autoupdate(j):
    if shutil.which("apt-get"):
        if not shutil.which("unattended-upgrade"):
            j.cmd(["apt-get", "install", "-y", "unattended-upgrades"], None)
        j.write_file("/etc/apt/apt.conf.d/20auto-upgrades",
                     'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')
    elif shutil.which("dnf"):
        j.cmd(["dnf", "install", "-y", "dnf-automatic"], None, check=False)
        conf = "/etc/dnf/automatic.conf"
        if os.path.exists(conf):
            txt = open(conf).read()
            new = txt.replace("upgrade_type = default", "upgrade_type = security").replace("apply_updates = no", "apply_updates = yes")
            j.write_file(conf, new)
        j.cmd(["systemctl", "enable", "--now", "dnf-automatic.timer"], ["systemctl", "disable", "--now", "dnf-automatic.timer"])
    else:
        raise FixError("unsupported package manager")


def lnx_shm(j):
    fstab = open("/etc/fstab").read()
    if "/dev/shm" not in fstab:
        j.write_file("/etc/fstab", fstab.rstrip("\n") + "\ntmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0  # AttackGuard\n")
    j.cmd(["mount", "-o", "remount,nodev,nosuid,noexec", "/dev/shm"], ["mount", "-o", "remount,exec", "/dev/shm"])


# ------------------------------------------------------------------ macOS fixes
FWBIN = "/usr/libexec/ApplicationFirewall/socketfilterfw"
SUPL = "/Library/Preferences/com.apple.SoftwareUpdate"


def mac_firewall(j):
    j.cmd([FWBIN, "--setglobalstate", "on"], [FWBIN, "--setglobalstate", "off"])
    j.cmd([FWBIN, "--setstealthmode", "on"], [FWBIN, "--setstealthmode", "off"])


def mac_autoupdate(j):
    for k in ("AutomaticCheckEnabled", "AutomaticDownload", "AutomaticallyInstallMacOSUpdates", "CriticalUpdateInstall", "ConfigDataInstall"):
        prev = subprocess.run(["defaults", "read", SUPL, k], capture_output=True, text=True)
        undo = ["defaults", "write", SUPL, k, "-bool", "true" if prev.stdout.strip() == "1" else "false"] \
            if prev.returncode == 0 else ["defaults", "delete", SUPL, k]
        j.cmd(["defaults", "write", SUPL, k, "-bool", "true"], undo)


def mac_guest(j):
    j.cmd(["defaults", "write", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled", "-bool", "false"],
          ["defaults", "write", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled", "-bool", "true"])


def mac_gatekeeper(j):
    j.cmd(["spctl", "--global-enable"], None)


FIXES = {
    # id: (platform, risk, description, function)
    "WIN-WDIGEST": ("win32", "safe", "Stop WDigest keeping passwords in memory",
                    win_simple([(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential", 0)])),
    "WIN-LLMNR": ("win32", "safe", "Turn off LLMNR name resolution",
                  win_simple([(r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 0)])),
    "WIN-AUTORUN": ("win32", "safe", "Turn off AutoRun/AutoPlay on all drives",
                    win_simple([(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 255),
                                (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoAutorun", 1)])),
    "WIN-PSLOG": ("win32", "safe", "PowerShell script block and module logging", win_pslog),
    "WIN-CMDLINE": ("win32", "safe", "Log process creation with command lines", win_cmdline),
    "WIN-AUDITPOL": ("win32", "safe", "Turn on ASD-recommended security auditing", win_auditpol),
    "WIN-LOGSIZE": ("win32", "safe", "Security event log 1 GB", win_logsize),
    "WIN-DRIVERBLOCK": ("win32", "safe", "Microsoft vulnerable driver blocklist on (after restart)",
                        win_simple([(r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable", 1)])),
    "WIN-ANON": ("win32", "safe", "Block anonymous account/share enumeration",
                 win_simple([(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "RestrictAnonymous", 1),
                             (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "RestrictAnonymousSAM", 1)])),
    "WIN-SCREENLOCK": ("win32", "safe", "Lock screen after 15 minutes", win_simple([(SYS, "InactivityTimeoutSecs", 900)])),
    "WIN-RDPNLA": ("win32", "safe", "Require Network Level Authentication for RDP",
                   win_simple([(r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication", 1)])),
    "WIN-ASR": ("win32", "safe", "Add missing ASR rules in AUDIT mode (logs only; switch to block after review)", win_asr),
    "WIN-LSAPPL": ("win32", "moderate", "LSA protection (RunAsPPL), restart needed; can block old LSA plug-ins",
                   win_simple([(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", 1)])),
    "WIN-SMBSIGN": ("win32", "moderate", "Always require SMB signing (check old NAS/printers)",
                    win_simple([(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature", 1),
                                (r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters", "RequireSecuritySignature", 1)])),
    "WIN-SMB1": ("win32", "moderate", "Remove SMBv1 (restart needed)", win_feature_off("SMB1Protocol")),
    "WIN-PS2": ("win32", "moderate", "Remove Windows PowerShell 2.0", win_feature_off("MicrosoftWindowsPowerShellV2Root")),
    "WIN-IE11": ("win32", "moderate", "Disable Internet Explorer 11", win_feature_off("Internet-Explorer-Optional-amd64")),
    "WIN-DEFENDER": ("win32", "moderate", "Defender PUA blocking on, network protection in audit mode", win_defender),
    "WIN-FIREWALL": ("win32", "moderate", "Turn Windows Firewall on for all profiles", win_firewall),
    "WIN-ACCOUNTS": ("win32", "moderate", "Local password length 15, lock after 5 bad passwords", win_accounts),
    "LNX-SYSCTL": ("linux", "safe", "ASD kernel/network security settings (sysctl)", lnx_sysctl),
    "LNX-SSH": ("linux", "moderate", "Harden SSH (no root login if another admin exists, 4 tries, no X11)", lnx_ssh),
    "LNX-AUDIT": ("linux", "moderate", "Install/enable auditd with execution and identity rules", lnx_audit),
    "LNX-AUTOUPDATE": ("linux", "moderate", "Turn on automatic security updates", lnx_autoupdate),
    "LNX-SHM": ("linux", "moderate", "Mount /dev/shm noexec,nosuid,nodev", lnx_shm),
    "MAC-FIREWALL": ("darwin", "safe", "Turn on the firewall and stealth mode", mac_firewall),
    "MAC-AUTOUPDATE": ("darwin", "safe", "Turn on all automatic update options", mac_autoupdate),
    "MAC-GUEST": ("darwin", "safe", "Turn off the guest account", mac_guest),
    "MAC-GATEKEEPER": ("darwin", "safe", "Turn Gatekeeper on", mac_gatekeeper),
}


def available(platform=None):
    p = platform or sys.platform
    p = "linux" if p.startswith("linux") else p
    return {k: v for k, v in FIXES.items() if v[0] == p}


def journal_path(data_dir):
    return os.path.join(data_dir, "hardening-undo.json")


def apply(ids, data_dir, log=print):
    fixes = available()
    if ids == ["safe"]:
        ids = [k for k, v in fixes.items() if v[1] == "safe"]
    unknown = [i for i in ids if i not in fixes]
    if unknown:
        raise FixError(f"unknown fix id(s) for this OS: {', '.join(unknown)}")
    path = journal_path(data_dir)
    hist = json.load(open(path)) if os.path.exists(path) else []
    done = []
    for i in ids:
        j = Journal()
        try:
            fixes[i][3](j)
            log(f"  OK    {i}: {fixes[i][2]}")
            done.append(i)
        except Exception as e:
            log(f"  FAIL  {i}: {e}")
            undo_actions(j.actions)  # roll back the partial change
            continue
        finally:
            if j.actions and i in done:
                hist.append({"fix": i, "ts": datetime.now().isoformat(timespec="seconds"), "actions": j.actions})
    os.makedirs(data_dir, exist_ok=True)
    with open(path, "w") as f:
        json.dump(hist, f, indent=1)
    return done


def undo(data_dir, fix_id=None, log=print):
    path = journal_path(data_dir)
    if not os.path.exists(path):
        log("Nothing to undo.")
        return
    hist = json.load(open(path))
    keep = []
    for entry in reversed(hist):
        if fix_id and entry["fix"] != fix_id:
            keep.insert(0, entry)
            continue
        log(f"Undoing {entry['fix']} (applied {entry['ts']})")
        for m in undo_actions(entry["actions"]):
            log("   " + m)
    with open(path, "w") as f:
        json.dump(keep, f, indent=1)
