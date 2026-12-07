"""macOS: Essential Eight (where it applies) + ASD/ISM system hardening checks."""
from __future__ import annotations

import glob
import os
import plistlib
import re
import subprocess
from datetime import date, datetime

from .model import Result

# Apple patches the current macOS and the two before it. Update when a new macOS ships (usually September).
SUPPORTED_MAJORS = {26: "macOS Tahoe 26", 15: "macOS Sequoia 15", 14: "macOS Sonoma 14"}
LATEST_TWO = (26, 15)
SU_PLIST = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
BACKUP_APPS = ["/Applications/Backblaze.app", "/Applications/Carbon Copy Cloner.app", "/Applications/Arq.app",
               "/Applications/SuperDuper!.app", "/Applications/Acronis True Image.app", "/Library/Application Support/Veeam"]


def sh(args, timeout=60):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""


def _plist(path):
    try:
        with open(path, "rb") as f:
            return plistlib.load(f)
    except Exception:
        return {}


def collect():
    f = {}
    f["version"] = sh(["sw_vers", "-productVersion"])[1]
    f["hostname"] = sh(["scutil", "--get", "ComputerName"])[1] or os.uname().nodename
    su = _plist(SU_PLIST)
    f["su"] = {k: su.get(k) for k in ("AutomaticCheckEnabled", "AutomaticDownload", "AutomaticallyInstallMacOSUpdates",
                                       "CriticalUpdateInstall", "ConfigDataInstall")}
    f["su"]["managed"] = _plist("/Library/Managed Preferences/com.apple.SoftwareUpdate.plist")
    f["recommended_updates"] = [u.get("Display Name", u.get("Identifier", "?")) for u in su.get("RecommendedUpdates", [])]
    last = su.get("LastFullSuccessfulDate") or su.get("LastSuccessfulDate")
    f["last_update_check"] = last.date().isoformat() if hasattr(last, "date") else None
    f["appstore_auto"] = _plist("/Library/Preferences/com.apple.commerce.plist").get("AutoUpdate")
    f["sip"] = sh(["csrutil", "status"])[1]
    f["gatekeeper"] = sh(["spctl", "--status"])[1]
    f["filevault"] = sh(["fdesetup", "status"])[1]
    fwbin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    f["firewall"] = sh([fwbin, "--getglobalstate"])[1]
    f["stealth"] = sh([fwbin, "--getstealthmode"])[1]
    rc, out = sh(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
    f["admins"] = out.split(":", 1)[1].split() if rc == 0 and ":" in out else []
    lw = _plist("/Library/Preferences/com.apple.loginwindow.plist")
    f["guest"] = lw.get("GuestEnabled")
    f["autologin"] = lw.get("autoLoginUser")
    f["remote_login"] = sh(["systemsetup", "-getremotelogin"])[1]
    f["screensharing"] = sh(["launchctl", "print", "system/com.apple.screensharing"])[0] == 0
    f["ard"] = os.path.exists("/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd")
    sud = ""
    for p in ["/etc/sudoers"] + glob.glob("/etc/sudoers.d/*"):
        try:
            sud += open(p, encoding="utf-8", errors="ignore").read() + "\n"
        except OSError:
            pass
    f["nopasswd"] = [l.strip() for l in sud.splitlines() if "NOPASSWD" in l and not l.strip().startswith("#")]
    f["tm_latest"] = sh(["tmutil", "latestbackup"], 30)[1]
    f["tm_dest"] = sh(["tmutil", "destinationinfo"], 30)[1]
    f["backup_apps"] = [os.path.basename(a) for a in BACKUP_APPS if os.path.exists(a)]
    f["mdm"] = sh(["profiles", "status", "-type", "enrollment"])[1]
    f["office"] = os.path.exists("/Applications/Microsoft Word.app") or os.path.exists("/Applications/Microsoft Excel.app")
    mac = {}
    for app in ("Word", "Excel", "PowerPoint"):
        d = _plist(f"/Library/Managed Preferences/com.microsoft.{app}.plist") or _plist(f"/Library/Preferences/com.microsoft.{app}.plist")
        mac[app] = {"state": d.get("VisualBasicMacroExecutionState"), "allow": d.get("AllowVisualBasicToBindToSystem"),
                    "managed": bool(_plist(f"/Library/Managed Preferences/com.microsoft.{app}.plist"))}
    f["office_macros"] = mac
    f["browser_policy"] = [p for p in glob.glob("/Library/Managed Preferences/com.google.Chrome.plist")
                           + glob.glob("/Library/Managed Preferences/com.microsoft.Edge.plist")
                           + glob.glob("/Library/Managed Preferences/org.mozilla.firefox.plist")
                           + glob.glob("/Library/Managed Preferences/com.apple.Safari.plist")]
    f["screenlock"] = sh(["sysadminctl", "-screenLock", "status"])[1]
    f["sharing_smb"] = sh(["launchctl", "print", "system/com.apple.smbd"])[0] == 0
    return f


def evaluate(f, today=None):
    today = today or date.today()
    R = Result("macos", f.get("hostname", ""), "workstation", datetime.now().isoformat(timespec="seconds"))
    ver = f.get("version") or "0"
    try:
        major = int(ver.split(".")[0])
    except ValueError:
        major = 0
    sup = major in SUPPORTED_MAJORS
    R.add("E8-OS-SUPPORTED", "patch_os", 1, "macOS version still gets security updates", "PASS" if sup else "FAIL",
          f"macOS {ver} ({SUPPORTED_MAJORS.get(major, 'no longer supported by Apple')})",
          "" if sup else "Upgrade to a supported macOS (Apple patches the latest three versions).")
    R.add("E8-OS-LATEST", "patch_os", 3, "Latest or previous macOS release", "PASS" if major in LATEST_TWO else "FAIL",
          f"macOS {ver}", "" if major in LATEST_TWO else "Upgrade to the newest macOS.")
    rec = f.get("recommended_updates") or []
    R.add("E8-OS-PATCHED", "patch_os", 1, "No outstanding macOS updates", "PASS" if not rec else "FAIL",
          ("Waiting: " + ", ".join(rec[:5])) if rec else f"None waiting (last check {f.get('last_update_check') or 'unknown'}).",
          "Install them: System Settings > General > Software Update." if rec else "")
    su = f.get("su") or {}
    m = su.get("managed") or {}
    auto = {k: m.get(k, su.get(k)) for k in ("AutomaticCheckEnabled", "AutomaticDownload", "AutomaticallyInstallMacOSUpdates",
                                               "CriticalUpdateInstall", "ConfigDataInstall")}
    off = [k for k, v in auto.items() if v is False or (v is None and k in ("AutomaticallyInstallMacOSUpdates",))]
    R.add("E8-OS-AUTOUPDATE", "patch_os", 1, "Automatic macOS and security response updates on", "PASS" if not off else "WARN",
          ("Off: " + ", ".join(off)) if off else "All automatic update settings on.",
          "Turn on all options in Software Update > Automatic updates." if off else "", fix_id="MAC-AUTOUPDATE" if off else "")
    R.add("E8-APP-AUTO", "patch_apps", 1, "App Store apps update automatically", "PASS" if f.get("appstore_auto") is not False else "WARN",
          f"App Store AutoUpdate={f.get('appstore_auto')}", "Turn on App Store automatic updates." if f.get("appstore_auto") is False else "")
    R.add("E8-APP-CORE-PATCHED", "patch_apps", 1, "Browsers, Office, PDF and security apps patched within two weeks", "MANUAL", "",
          "Keep Microsoft AutoUpdate, Chrome/Firefox auto-update and other vendor updaters on.")
    R.add("E8-MFA-ONLINE", "mfa", 1, "MFA for online services and remote access", "MANUAL", "",
          "Use MFA everywhere; passkeys or FIDO2 keys for phishing resistance (ML2+).")
    adm = f.get("admins") or []
    adm = [a for a in adm if a not in ("root", "_mbsetupuser")]
    R.add("E8-ADM-COUNT", "admin", 1, "Daily user is not an administrator / few admins", "PASS" if len(adm) <= 1 else "WARN",
          f"Admin accounts: {', '.join(adm) or 'none'}", "Use a standard account for daily work and a separate admin account." if len(adm) > 1 else "")
    np = f.get("nopasswd") or []
    R.add("E8-ADM-NOPASSWD", "admin", 1, "sudo asks for a password", "WARN" if np else "PASS", " | ".join(np[:3]) or "OK",
          "Remove NOPASSWD rules from /etc/sudoers." if np else "")
    gk = "enabled" in (f.get("gatekeeper") or "").lower()
    R.add("E8-AC-GATEKEEPER", "app_control", 1, "Gatekeeper only allows App Store and identified developers", "PASS" if gk else "FAIL",
          f.get("gatekeeper") or "unknown", "" if gk else "sudo spctl --global-enable", fix_id="" if gk else "MAC-GATEKEEPER")
    R.add("E8-AC-ALLOWLIST", "app_control", 2, "Application allowlisting (beyond Gatekeeper)", "MANUAL",
          "Gatekeeper checks signatures but does not allowlist specific apps.",
          "Use an MDM or allowlisting tool (e.g. Santa) to allow only approved apps.")
    sip = "enabled" in (f.get("sip") or "").lower()
    R.add("MAC-SIP", "os_hardening", None, "System Integrity Protection on", "PASS" if sip else "FAIL", f.get("sip") or "unknown",
          "" if sip else "Re-enable SIP from Recovery: csrutil enable")
    if f.get("office"):
        mac = f.get("office_macros") or {}
        dis = all((v.get("state") or "") in ("DisabledWithoutWarnings", "DisabledWithWarnings") for v in mac.values())
        R.add("E8-MAC-DISABLED", "macros", 1, "Office macros disabled by policy", "PASS" if dis and all(v["managed"] for v in mac.values()) else "FAIL",
              "; ".join(f"{k}: {v.get('state')}" for k, v in mac.items()),
              "Deploy an MDM profile setting VisualBasicMacroExecutionState = DisabledWithoutWarnings.")
        sys_ok = all(v.get("allow") is False for v in mac.values())
        R.add("E8-MAC-WIN32", "macros", 2, "Macros cannot call system APIs", "PASS" if sys_ok else "FAIL",
              "AllowVisualBasicToBindToSystem", "" if sys_ok else "Set AllowVisualBasicToBindToSystem = false via MDM.")
    else:
        R.add("E8-MAC-OFFICE", "macros", 1, "Microsoft Office macros restricted", "NA", "Microsoft Office not installed.")
    bp = f.get("browser_policy") or []
    R.add("E8-UAH-BROWSERPOLICY", "app_hardening", 1, "Browsers managed by policy (users cannot change security settings)",
          "PASS" if bp else "FAIL", ", ".join(os.path.basename(p) for p in bp) or "No managed browser profiles.",
          "" if bp else "Deploy browser configuration profiles via MDM, including a forced ad blocker.")
    R.add("E8-UAH-CENTRAL", "app_hardening", 2, "Logs collected centrally", "MANUAL", "",
          "Forward macOS unified logs / AttackGuard alerts to a SIEM.")
    tm = f.get("tm_latest") or ""
    tm_date = re.search(r"(\d{4})-(\d{2})-(\d{2})", tm)
    tm_age = (today - date(int(tm_date[1]), int(tm_date[2]), int(tm_date[3]))).days if tm_date else None
    ok = (tm_age is not None and tm_age <= 7) or bool(f.get("backup_apps"))
    R.add("E8-BAK-PERFORMED", "backups", 1, "Backups are being performed", "PASS" if ok else "FAIL",
          f"Time Machine latest: {tm or 'none'}; other backup apps: {', '.join(f.get('backup_apps') or []) or 'none'}",
          "" if ok else "Set up Time Machine (System Settings > General > Time Machine) or another backup.")
    R.add("E8-BAK-RESTORE", "backups", 1, "Restores are tested", "MANUAL", "", "Test restoring files at least once a year.")
    fv = "on" in (f.get("filevault") or "").lower()
    R.add("MAC-FILEVAULT", "os_hardening", None, "FileVault disk encryption on", "PASS" if fv else "FAIL", f.get("filevault") or "unknown",
          "" if fv else "Turn on FileVault: System Settings > Privacy & Security > FileVault.")
    fw = "enabled" in (f.get("firewall") or "").lower() and "disabled" not in (f.get("firewall") or "").lower()
    R.add("MAC-FIREWALL", "os_hardening", None, "Firewall on", "PASS" if fw else "FAIL", f.get("firewall") or "unknown",
          "" if fw else "Turn on the firewall.", fix_id="" if fw else "MAC-FIREWALL")
    st = "enabled" in (f.get("stealth") or "").lower() or "is on" in (f.get("stealth") or "").lower()
    R.add("MAC-STEALTH", "os_hardening", None, "Firewall stealth mode on", "PASS" if st else "WARN", f.get("stealth") or "unknown",
          "" if st else "Turn on stealth mode.", fix_id="" if st else "MAC-FIREWALL")
    R.add("MAC-GUEST", "os_hardening", None, "Guest account off", "FAIL" if f.get("guest") else "PASS", f"GuestEnabled={f.get('guest')}",
          "Turn off the guest user." if f.get("guest") else "", fix_id="MAC-GUEST" if f.get("guest") else "")
    R.add("MAC-AUTOLOGIN", "os_hardening", None, "Automatic login off", "FAIL" if f.get("autologin") else "PASS",
          f"autoLoginUser={f.get('autologin')}", "Turn off automatic login (Users & Groups)." if f.get("autologin") else "")
    rl = ": on" in (f.get("remote_login") or "").lower()
    R.add("MAC-REMOTELOGIN", "os_hardening", None, "Remote Login (SSH) off unless needed", "WARN" if rl else "PASS",
          f.get("remote_login") or "unknown", "Turn off Remote Login if you do not need it." if rl else "")
    rs = f.get("screensharing") or f.get("ard")
    R.add("MAC-SCREENSHARING", "os_hardening", None, "Screen Sharing / Remote Management off unless needed", "WARN" if rs else "PASS",
          f"Screen Sharing: {f.get('screensharing')}, Remote Management: {f.get('ard')}",
          "Turn off in System Settings > General > Sharing." if rs else "")
    sl = f.get("screenlock") or ""
    sl_ok = "immediate" in sl.lower()
    R.add("MAC-SCREENLOCK", "os_hardening", None, "Password required immediately after sleep/screen saver",
          "PASS" if sl_ok else "WARN", sl or "unknown", "" if sl_ok else "Set 'Require password' to Immediately (Lock Screen settings).")
    return R


def run():
    return evaluate(collect())
