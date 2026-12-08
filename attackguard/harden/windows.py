"""Windows: Essential Eight + ASD Windows hardening checks, evaluated from facts gathered by windows_collect.ps1."""
from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import date, datetime

from .model import Result

HERE = os.path.dirname(os.path.abspath(__file__))

# Windows builds -> (name, end of security updates by edition family). "pro" = Home/Pro, "ent" = Enterprise/Education.
# Source: Microsoft lifecycle pages. Review every release (packaging/RELEASE-CHECKLIST.md).
CLIENT_BUILDS = {
    19044: ("Windows 10 21H2 (LTSC 2021)", {"pro": "2022-06-13", "ent": "2024-06-11", "ltsc": "2027-01-12"}),
    19045: ("Windows 10 22H2", {"pro": "2025-10-14", "ent": "2025-10-14"}),
    22621: ("Windows 11 22H2", {"pro": "2024-10-08", "ent": "2025-10-14"}),
    22631: ("Windows 11 23H2", {"pro": "2025-11-11", "ent": "2026-11-10"}),
    26100: ("Windows 11 24H2 (LTSC 2024)", {"pro": "2026-10-13", "ent": "2027-10-12", "ltsc": "2029-10-09"}),
    26200: ("Windows 11 25H2", {"pro": "2027-10-12", "ent": "2028-10-10"}),
}
SERVER_BUILDS = {
    9600: ("Windows Server 2012 R2", "2023-10-10"),
    14393: ("Windows Server 2016", "2027-01-12"),
    17763: ("Windows Server 2019", "2029-01-09"),
    20348: ("Windows Server 2022", "2031-10-14"),
    26100: ("Windows Server 2025", "2034-10-10"),
}
# Office versions whose support has ended (Microsoft lifecycle)
OFFICE_EOL = [
    (re.compile(r"Office (Professional|Standard|Home|Small Business).*20(07|10|13|16|19)\b|Office\s?20(07|10|13|16|19)\b", re.I), "ended"),
    (re.compile(r"(ProPlus|Standard|HomeBusiness|HomeStudent|Professional)20(16|19)(Retail|Volume)", re.I), "ended"),
    (re.compile(r"(ProPlus|Standard|HomeBusiness|HomeStudent|Professional)2021(Retail)", re.I), "ended 2026-10-13"),
]
UNSUPPORTED_APPS = [
    (re.compile(r"Adobe Flash", re.I), "Adobe Flash Player (end of life since 2020)"),
    (re.compile(r"^Adobe Reader (X|XI|9|8)\b", re.I), "old Adobe Reader"),
    (re.compile(r"Java\(TM\) [0-6] |Java [0-7] Update", re.I), "old Java runtime"),
    (re.compile(r"Silverlight", re.I), "Microsoft Silverlight (end of life since 2021)"),
    (re.compile(r"QuickTime", re.I), "Apple QuickTime for Windows (unsupported)"),
]
CORE_APP = re.compile(r"Google Chrome|Mozilla Firefox|Microsoft Edge$|Microsoft 365|Microsoft Office|Outlook|Thunderbird|"
                      r"Adobe Acrobat|Foxit|PDF|Brave|Opera", re.I)

# ASR rule GUIDs (Microsoft Defender attack surface reduction)
ASR = {
    "office_child": "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
    "office_exec_content": "3b576869-a4ec-4529-8536-b80a7769e899",
    "office_inject": "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",
    "macro_win32": "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b",
    "comm_child": "26190899-1602-49e8-8b27-eb1d0a1ce869",
    "pdf_child": "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c",
    "email_exec": "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",
    "lsass": "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
    "vuln_driver": "56a863a9-875e-4185-98a7-b882c64b5ce5",
    "obfuscated_scripts": "5beb7efe-fd9a-4556-801d-275e5ffc04cc",
    "js_vbs_launch": "d3e037e1-3eb8-44c8-a917-57927947596d",
    "psexec_wmi": "d1e49aac-8f56-4280-b9ba-993a6d77406c",
    "usb_untrusted": "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",
    "ransomware": "c1db55ab-c21a-4637-bb3f-a12568109d35",
    "wmi_persistence": "e6db77e5-3df2-4cf1-b95a-636979351e5b",
}
AD_BLOCKERS = {"ddkjiahejlhfcafbddmgiahcphecmpfh", "cjpalhdlnbpafiamejdnhcphjbkeiagm", "odfafepnkmbhccpbejgmiehpchacaeak",
               "gighmmpiobklfepjocnamgkkbiglidom", "bgnkhhnnamicmpeenaelnjfhikgbkllg"}


def collect(timeout=300):
    """Run the read-only PowerShell collector and return its JSON facts.

    Output goes to temporary files rather than pipes, and on timeout the whole process tree is
    killed, so a stuck cmdlet (or a child process it started) can never hang AttackGuard.
    """
    import tempfile
    ps = os.path.join(HERE, "windows_collect.ps1")
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        p = subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", ps],
                             stdin=subprocess.DEVNULL, stdout=out_f, stderr=err_f)
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
            p.kill()
            raise RuntimeError(f"collecting Windows settings took longer than {timeout // 60} minutes; set "
                               "ATTACKGUARD_TRACE=1 and run again to see which section is slow")
        out_f.seek(0); err_f.seek(0)
        out = out_f.read().decode("utf-8-sig", "replace").strip()
        err = err_f.read().decode("utf-8", "replace").strip()
    if not out.startswith("{"):
        raise RuntimeError(f"could not collect Windows settings (run as Administrator): {err[:300]}")
    return json.loads(out)


def _days_since(s, today):
    if not s:
        return None
    for fmt in ("%Y-%m-%d", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M"):
        try:
            return (today - datetime.strptime(s.split(" ")[0] if fmt == "%Y-%m-%d" else s, fmt).date()).days
        except ValueError:
            continue
    return None


def _asr_state(facts, key):
    d = facts.get("defender") or {}
    ids = [str(i).lower() for i in (d.get("asr_ids") or []) if i]
    acts = d.get("asr_actions") or []
    g = ASR[key]
    if g in ids:
        a = acts[ids.index(g)] if ids.index(g) < len(acts) else None
        return {1: "block", 2: "audit", 6: "warn", 0: "off"}.get(a, str(a))
    return "off"


def evaluate(facts, today=None):
    today = today or date.today()
    os_ = facts.get("os") or {}
    server = os_.get("product_type", 1) != 1
    role = "server" if server else "workstation"
    R = Result("windows", os_.get("hostname", ""), role, datetime.now().isoformat(timespec="seconds"))
    apps = facts.get("apps") or []
    names = [a.get("name") or "" for a in apps]
    office_installed = bool((facts.get("office_c2r") or {}).get("products")) or any(
        re.search(r"Microsoft (Office|365)", n) for n in names)
    build = os_.get("build", 0)
    edition = (os_.get("edition") or "").lower()

    # ======================= Patch operating systems
    if server:
        name, end = SERVER_BUILDS.get(build, (f"Windows Server build {build}", None))
    else:
        name, ends = CLIENT_BUILDS.get(build, (f"Windows build {build}", None))
        if "enterprise" in edition and edition.endswith("s"):  # EnterpriseS / IoTEnterpriseS = LTSC
            fam = "ltsc"
        elif any(x in edition for x in ("enterprise", "education")):
            fam = "ent"
        else:
            fam = "pro"
        end = (ends.get(fam) or ends.get("ent")) if ends else None
    if end:
        left = (date.fromisoformat(end) - today).days
        if left < 0:
            R.add("E8-OS-SUPPORTED", "patch_os", 1, "Operating system is still supported by Microsoft", "FAIL",
                  f"{name} ({os_.get('edition')}) stopped getting security updates on {end}.",
                  "Upgrade to a supported Windows version (or enrol in Extended Security Updates while you upgrade).")
        else:
            R.add("E8-OS-SUPPORTED", "patch_os", 1, "Operating system is still supported by Microsoft",
                  "WARN" if left < 120 else "PASS", f"{name}: security updates until {end} ({left} days).",
                  "Plan the upgrade now." if left < 120 else "")
    else:
        R.add("E8-OS-SUPPORTED", "patch_os", 1, "Operating system is still supported by Microsoft", "WARN",
              f"Build {build} is not in AttackGuard's support table.", "Check the version on Microsoft's lifecycle site.")
    latest_ok = (server and build >= 20348) or (not server and build >= 26100)
    R.add("E8-OS-LATEST", "patch_os", 3, "Latest or previous release of the operating system", "PASS" if latest_ok else "FAIL",
          name, "" if latest_ok else "Move to the newest Windows release (or the one before it).")
    last = facts.get("last_security_update") or facts.get("last_hotfix")
    age = _days_since(last, today)
    if age is None:
        R.add("E8-OS-PATCHED", "patch_os", 1, "Operating system patched within one month", "WARN",
              "Could not read the update history.", "Open Windows Update and install all updates.")
    else:
        R.add("E8-OS-PATCHED", "patch_os", 1, "Operating system patched within one month",
              "PASS" if age <= 31 else "FAIL", f"Last security/cumulative update installed {last} ({age} days ago).",
              "" if age <= 31 else "Install the latest cumulative update now (Settings > Windows Update).")
        lim = 14 if server else 31
        R.add("E8-OS-PATCHED-2W", "patch_os", 2 if server else 3,
              "Patched within two weeks (internet-facing servers) / 48 hours when exploited",
              "PASS" if age <= lim else "WARN", f"{age} days since the last update.",
              "Patch internet-facing servers within 2 weeks, and within 48 hours when an exploit exists.")
    au_off = facts.get("wu_no_auto_update") == 1 or facts.get("wuauserv_start") == "Disabled"
    R.add("E8-OS-AUTOUPDATE", "patch_os", 1, "Windows Update is enabled", "FAIL" if au_off else "PASS",
          f"Windows Update service: {facts.get('wuauserv_start')}; NoAutoUpdate policy: {facts.get('wu_no_auto_update')}",
          "Enable the Windows Update service and automatic updates (or patch through WSUS/Intune)." if au_off else "")
    R.add("E8-OS-SCAN", "patch_os", 1, "Vulnerability scanner runs at least fortnightly (daily for internet-facing)", "MANUAL",
          "AttackGuard cannot see your vulnerability scanner.",
          "Use a vulnerability scanner (e.g. Microsoft Defender Vulnerability Management, Tenable, Qualys, OpenVAS).")

    # ======================= Patch applications
    bad = []
    for n in names:
        for rx, why in UNSUPPORTED_APPS:
            if rx.search(n):
                bad.append(f"{n} - {why}")
        for rx, why in OFFICE_EOL:
            if rx.search(n):
                bad.append(f"{n} - support {why}")
    for rx, why in OFFICE_EOL:
        if rx.search(str((facts.get("office_c2r") or {}).get("products") or "")):
            bad.append(f"Office {facts['office_c2r']['products']} - support {why}")
    R.add("E8-APP-UNSUPPORTED", "patch_apps", 1, "No unsupported office suites, browsers, PDF software or plug-ins",
          "FAIL" if bad else "PASS", "; ".join(sorted(set(bad))[:8]) or "None found among installed programs.",
          "Uninstall or upgrade the listed programs." if bad else "")
    c2r = facts.get("office_c2r") or {}
    if c2r.get("products"):
        ok = str(c2r.get("updates_enabled", "True")).lower() != "false"
        R.add("E8-APP-OFFICE-UPDATES", "patch_apps", 1, "Microsoft 365 / Office automatic updates on", "PASS" if ok else "FAIL",
              f"Office {c2r.get('products')} version {c2r.get('version')}, updates enabled: {c2r.get('updates_enabled')}",
              "" if ok else "Turn on Office updates (File > Account > Update Options > Enable Updates).")
    core = sorted({n for n in names if CORE_APP.search(n)})
    R.add("E8-APP-CORE-PATCHED", "patch_apps", 1,
          "Browsers, Office, email, PDF and security software patched within two weeks", "MANUAL",
          "Installed core apps: " + (", ".join(core[:10]) or "none detected"),
          "Keep browser and Office auto-update on and confirm with a vulnerability scanner (weekly scans).")
    R.add("E8-APP-OTHER-PATCHED", "patch_apps", 2, "Other applications patched within one month", "MANUAL",
          f"{len(names)} programs installed.", "Patch all other software monthly; remove software you do not need.")

    # ======================= MFA (mostly organisational)
    R.add("E8-MFA-ONLINE", "mfa", 1, "MFA for online services (email, Microsoft 365, VPN, remote access)", "MANUAL",
          "Cloud/online service MFA cannot be seen from this computer.",
          "Turn on MFA for every online service; use phishing-resistant MFA (FIDO2 keys, Windows Hello for Business, passkeys) for ML2+.")
    rdp_on = (facts.get("rdp") or {}).get("deny") == 0
    whfb = facts.get("whfb") == 1
    R.add("E8-MFA-SYSTEMS", "mfa", 2, "Phishing-resistant MFA to log on to systems (admins and users)",
          "PASS" if whfb else "MANUAL",
          ("Windows Hello for Business policy is on." if whfb else "No Windows Hello for Business policy found.") +
          (" Remote Desktop is ON." if rdp_on else ""),
          "" if whfb else "Use Windows Hello for Business or smart cards/FIDO2 keys; put RDP behind a VPN or gateway with MFA.")

    # ======================= Restrict administrative privileges
    admins = facts.get("local_admins") or []
    names_adm = [a.get("name", "") for a in admins]
    R.add("E8-ADM-COUNT", "admin", 1, "Few local administrators (privileged access validated)",
          "PASS" if len(admins) <= 3 else "WARN", f"{len(admins)} members of Administrators: {', '.join(names_adm[:10])}",
          "Remove everyday user accounts from the local Administrators group; use separate admin accounts." if len(admins) > 3 else "")
    users = facts.get("local_users") or []
    builtin = next((u for u in users if str(u.get("sid", "")).endswith("-500")), None)
    if builtin:
        R.add("WIN-BUILTIN-ADMIN", "os_hardening", None, "Built-in Administrator account disabled",
              "FAIL" if builtin.get("enabled") else "PASS", f"{builtin.get('name')}: enabled={builtin.get('enabled')}",
              "Disable it: net user Administrator /active:no (after making sure another admin account exists)." if builtin.get("enabled") else "",
              ref="win")
    guest = next((u for u in users if str(u.get("sid", "")).endswith("-501")), None)
    if guest:
        R.add("WIN-GUEST", "os_hardening", None, "Guest account disabled", "FAIL" if guest.get("enabled") else "PASS",
              f"enabled={guest.get('enabled')}", "net user Guest /active:no" if guest.get("enabled") else "", ref="win")
    stale = [u["name"] for u in users if u.get("enabled") and u.get("last_logon")
             and (_days_since(u["last_logon"], today) or 0) > 45 and not str(u.get("sid", "")).endswith(("-500", "-501", "-503", "-504"))]
    R.add("E8-ADM-INACTIVE", "admin", 2, "Accounts disabled after 45 days of inactivity", "WARN" if stale else "PASS",
          ("Enabled but unused for 45+ days: " + ", ".join(stale)) if stale else "No stale enabled local accounts.",
          "Disable accounts not used for 45 days." if stale else "")
    laps = facts.get("laps") or {}
    has_laps = any(v not in (None, 0, "0") for v in laps.values())
    R.add("E8-ADM-LAPS", "admin", 2, "Local administrator passwords are unique and managed (LAPS)",
          "PASS" if has_laps else ("WARN" if facts.get("os", {}).get("domain_joined") else "MANUAL"),
          "Windows LAPS / legacy LAPS policy found." if has_laps else "No LAPS policy found.",
          "" if has_laps else "Enable Windows LAPS (built into Windows since April 2023) via Group Policy or Intune.")
    uac = facts.get("uac") or {}
    R.add("WIN-UAC", "admin", 1, "User Account Control is on", "FAIL" if uac.get("enable_lua") == 0 else "PASS",
          f"EnableLUA={uac.get('enable_lua')}, ConsentPromptBehaviorAdmin={uac.get('admin_prompt')}",
          "Turn UAC on (EnableLUA=1)." if uac.get("enable_lua") == 0 else "", ref="win")
    R.add("WIN-REMOTE-UAC", "admin", 1, "Local accounts cannot be used for remote admin (pass-the-hash protection)",
          "FAIL" if uac.get("local_account_token_filter") == 1 else "PASS",
          f"LocalAccountTokenFilterPolicy={uac.get('local_account_token_filter')}",
          "Remove LocalAccountTokenFilterPolicy or set it to 0." if uac.get("local_account_token_filter") == 1 else "", ref="win")
    dg = facts.get("deviceguard") or {}
    running = [int(x) for x in (dg.get("services_running") or []) if str(x).isdigit()]
    R.add("E8-ADM-CREDGUARD", "admin", 3, "Credential Guard running", "PASS" if 1 in running else "FAIL",
          f"Device Guard services running: {running or 'none'}",
          "" if 1 in running else "Enable Credential Guard (Group Policy: Turn On Virtualization Based Security).", fix_id="")
    R.add("E8-ADM-HVCI", "admin", 3, "Memory integrity (HVCI) running", "PASS" if 2 in running else "FAIL",
          f"Device Guard services running: {running or 'none'}",
          "" if 2 in running else "Turn on Memory integrity (Windows Security > Device security > Core isolation).")
    lsa = facts.get("lsa") or {}
    ppl = lsa.get("run_as_ppl") in (1, 2)
    R.add("E8-ADM-LSAPPL", "admin", 3, "LSA protection (RunAsPPL) on", "PASS" if ppl else "FAIL", f"RunAsPPL={lsa.get('run_as_ppl')}",
          "" if ppl else "Enable LSA protection, then restart.", fix_id="" if ppl else "WIN-LSAPPL")
    rcg = facts.get("remote_cred_guard") or {}
    rcg_ok = rcg.get("restricted_admin") in (1, 2, 3) or rcg.get("allow_protected") == 1
    R.add("E8-ADM-REMOTECG", "admin", 3, "Remote Credential Guard / Restricted Admin for RDP", "PASS" if rcg_ok else "FAIL",
          f"RestrictedRemoteAdministration={rcg.get('restricted_admin')}, AllowProtectedCreds={rcg.get('allow_protected')}",
          "" if rcg_ok else "Group Policy: 'Restrict delegation of credentials to remote servers' = Require Remote Credential Guard.")
    R.add("E8-ADM-NOINTERNET", "admin", 1, "Privileged accounts cannot use web browsing and email", "MANUAL",
          "Needs your account policy.", "Block internet/email for admin accounts (proxy/conditional access); admin from separate accounts.")
    wd = facts.get("wdigest")
    R.add("WIN-WDIGEST", "os_hardening", None, "WDigest does not store passwords in memory",
          "FAIL" if wd == 1 else "PASS", f"UseLogonCredential={wd}", "Set UseLogonCredential=0." if wd == 1 else "",
          fix_id="WIN-WDIGEST" if wd == 1 else "", ref="win")
    cl = facts.get("cached_logons")
    try:
        cl_i = int(cl) if cl is not None else 10
    except ValueError:
        cl_i = 10
    R.add("WIN-CACHED-LOGONS", "os_hardening", None, "Cached domain logons limited (ASD: 1)",
          "PASS" if cl_i <= 1 or not facts.get("os", {}).get("domain_joined") else "WARN", f"CachedLogonsCount={cl}",
          "Group Policy: 'Number of previous logons to cache' = 1." if cl_i > 1 else "", ref="win")
    lmc = lsa.get("lm_compat")
    R.add("WIN-NTLMV2", "os_hardening", None, "Only NTLMv2 allowed (refuse LM and NTLM)",
          "PASS" if lmc == 5 else "WARN", f"LmCompatibilityLevel={lmc}",
          "Set 'LAN Manager authentication level' to 'Send NTLMv2 response only. Refuse LM & NTLM' (5)." if lmc != 5 else "", ref="win")
    anon_ok = lsa.get("restrict_anonymous_sam", 1) == 1 and lsa.get("restrict_anonymous") == 1 and lsa.get("everyone_anon", 0) == 0
    R.add("WIN-ANON", "os_hardening", None, "Anonymous enumeration of accounts and shares blocked",
          "PASS" if anon_ok else "WARN",
          f"RestrictAnonymous={lsa.get('restrict_anonymous')}, RestrictAnonymousSAM={lsa.get('restrict_anonymous_sam')}",
          "" if anon_ok else "Set RestrictAnonymous=1 and RestrictAnonymousSAM=1.", fix_id="" if anon_ok else "WIN-ANON", ref="win")

    # ======================= Application control
    al = facts.get("applocker") or []
    al_enforced = [c for c in al if c.get("mode") == "Enabled" and int(c.get("rules") or 0) > 0]
    al_types = {c.get("type") for c in al_enforced}
    wdac_enf = dg.get("ci_user") == 2 or (bool(facts.get("wdac_policies")) and dg.get("ci_user") == 2)
    sac = facts.get("smart_app_control") == 1
    appctl = wdac_enf or {"Exe", "Script", "Msi"} <= al_types
    ev = (f"WDAC user-mode enforcement: {'on' if dg.get('ci_user') == 2 else 'off'}; "
          f"AppLocker enforced collections: {', '.join(sorted(al_types)) or 'none'}; "
          f"AppIDSvc: {facts.get('appidsvc')}; Smart App Control: {'on' if sac else 'off'}")
    need_l1 = not server  # ML1 covers workstations; servers come in at ML2/ML3
    R.add("E8-AC-ENABLED", "app_control", 1 if need_l1 else 2,
          "Application control blocks unapproved programs, scripts, installers, HTA, CHM and CPL files",
          "PASS" if appctl else ("WARN" if sac or al_types else "FAIL"), ev,
          "" if appctl else "Deploy App Control for Business (WDAC) or AppLocker in enforce mode covering exe, dll, scripts, msi.")
    if "Exe" in al_types and "Dll" not in al_types and not wdac_enf:
        R.add("E8-AC-DLL", "app_control", 1 if need_l1 else 2, "Application control also covers software libraries (DLLs)",
              "WARN", "AppLocker DLL rules are not enforced.", "Enable the AppLocker DLL rule collection (test in audit first).")
    R.add("E8-AC-MSBLOCK", "app_control", 2, "Microsoft recommended application blocklist applied",
          "WARN" if appctl else "FAIL", "Cannot confirm the blocklist automatically." if appctl else "No application control.",
          "Merge Microsoft's 'recommended block rules' into your WDAC policy.")
    vdb = facts.get("vuln_driver_blocklist")
    vdb_on = vdb == 1 or (vdb is None and build >= 22621) or _asr_state(facts, "vuln_driver") == "block"
    R.add("E8-AC-DRIVERBLOCK", "app_control", 3, "Microsoft vulnerable driver blocklist on", "PASS" if vdb_on else "FAIL",
          f"VulnerableDriverBlocklistEnable={vdb}", "" if vdb_on else "Turn on the vulnerable driver blocklist.",
          fix_id="" if vdb_on else "WIN-DRIVERBLOCK")
    ac_log = (facts.get("auditpol") or {}).get("Process Creation", "No Auditing")
    ac_log_ok = "Success" in ac_log and (appctl or sac)
    R.add("E8-AC-LOGGING", "app_control", 2, "Allowed and blocked execution events are logged", "PASS" if ac_log_ok else "WARN",
          f"Process Creation auditing: {ac_log}",
          "" if ac_log_ok else "Enable process creation auditing and forward AppLocker/WDAC logs to your SIEM.",
          fix_id="" if ac_log_ok else "WIN-CMDLINE")

    # ======================= Restrict Microsoft Office macros
    if not office_installed:
        R.add("E8-MAC-OFFICE", "macros", 1, "Microsoft Office macros restricted", "NA", "Microsoft Office not installed.")
    else:
        pol = facts.get("office_policies") or []
        main = [p for p in pol if p.get("app") in ("word", "excel", "powerpoint")]
        user_hives = {p["hive"] for p in pol if p["hive"] != "HKLM"} or {"HKLM"}

        def all_set(field, ok):
            # every Office app must have the policy in the machine hive or in every loaded user hive
            for a in ("word", "excel", "powerpoint"):
                vals = {p["hive"]: p.get(field) for p in main if p["app"] == a}
                if ok(vals.get("HKLM")):
                    continue
                if not all(ok(vals.get(h)) for h in user_hives):
                    return False
            return True
        disabled = all_set("vbawarnings", lambda v: v in (2, 3, 4))
        R.add("E8-MAC-DISABLED", "macros", 1, "Macros disabled for users without a business need (set by policy)",
              "PASS" if disabled else "FAIL", "Office policy VBAWarnings for Word/Excel/PowerPoint.",
              "" if disabled else "Group Policy/Intune: 'VBA Macro Notification Settings' = Disable all except digitally signed macros (or Disable all).",
              ref="office")
        internet = all_set("block_internet", lambda v: v == 1)
        R.add("E8-MAC-INTERNET", "macros", 1, "Macros in files from the internet are blocked", "PASS" if internet else "FAIL",
              "Office policy BlockContentExecutionFromInternet.", "" if internet else
              "Group Policy/Intune: 'Block macros from running in Office files from the Internet' = Enabled.", ref="office")
        scan = any(p.get("app") == "common" and p.get("macro_scan") in (1, 2) for p in pol)
        R.add("E8-MAC-AVSCAN", "macros", 1, "Macro antivirus scanning on", "PASS" if scan or facts.get("defender", {}).get("realtime") else "WARN",
              "Defender real-time protection scans macros (AMSI)." if facts.get("defender", {}).get("realtime") else "Macro runtime scan scope not set.",
              "Group Policy: 'Macro Runtime Scan Scope' = Enable for all documents.", ref="office")
        w32 = _asr_state(facts, "macro_win32")
        R.add("E8-MAC-WIN32", "macros", 2, "Macros blocked from making Win32 API calls (ASR)", "PASS" if w32 == "block" else "FAIL",
              f"ASR 'Block Win32 API calls from Office macros': {w32}", "" if w32 == "block" else
              "Enable this ASR rule (start in audit mode).", fix_id="" if w32 == "block" else "WIN-ASR")
        signed = all_set("vbawarnings", lambda v: v in (3, 4))
        R.add("E8-MAC-SIGNED", "macros", 3, "Only signed macros / trusted locations allowed", "PASS" if signed else "FAIL",
              "VBAWarnings=3 (signed only) or 4 (all disabled).", "" if signed else
              "Set 'Disable all except digitally signed macros' and sign approved macros with a trusted (V3) certificate.",
              ref="office")
        R.add("E8-MAC-USERCHANGE", "macros", 1, "Users cannot change macro security settings", "PASS" if disabled else "FAIL",
              "Settings are enforced by policy." if disabled else "No enforced macro policy.",
              "Set macro settings through Group Policy/Intune so users cannot change them.", ref="office")

    # ======================= User application hardening
    ie = (facts.get("features") or {}).get("Internet-Explorer-Optional-amd64", "NotPresent")
    R.add("E8-UAH-IE11", "app_hardening", 1, "Internet Explorer 11 disabled or removed",
          "PASS" if ie in ("Disabled", "NotPresent", "DisabledWithPayloadRemoved") else "FAIL", f"IE feature state: {ie}",
          "" if ie != "Enabled" else "Disable-WindowsOptionalFeature -Online -FeatureName Internet-Explorer-Optional-amd64",
          fix_id="" if ie != "Enabled" else "WIN-IE11")
    java = [n for n in names if re.search(r"\bJava\b.*(Update|\d)", n) and "Development Kit" not in n]
    R.add("E8-UAH-JAVA", "app_hardening", 1, "Browsers do not run Java from the internet", "PASS" if not java else "WARN",
          ("Java installed: " + ", ".join(java[:3])) if java else "No Java runtime installed.",
          "Modern browsers cannot run Java applets; remove the Java runtime if no app needs it." if java else "")
    br = facts.get("browsers") or {}
    fl = set(br.get("edge_forcelist") or []) | set(br.get("chrome_forcelist") or [])
    has_adblock = any(any(i in x for i in AD_BLOCKERS) for x in fl)
    R.add("E8-UAH-ADS", "app_hardening", 1, "Browsers block web advertisements", "PASS" if has_adblock else "FAIL",
          "Ad-blocking extension force-installed by policy." if has_adblock else "No ad-blocker forced by policy.",
          "" if has_adblock else "Force-install an ad blocker (e.g. uBlock Origin Lite) with ExtensionInstallForcelist in Edge/Chrome policy.")
    managed = (br.get("edge_policy_count") or 0) + (br.get("chrome_policy_count") or 0) > 0
    R.add("E8-UAH-BROWSERPOLICY", "app_hardening", 1, "Users cannot change browser security settings (managed by policy)",
          "PASS" if managed else "FAIL", f"Edge policies: {br.get('edge_policy_count') or 0}, Chrome policies: {br.get('chrome_policy_count') or 0}",
          "" if managed else "Manage browsers with Group Policy/Intune using ASD and vendor security baselines.")
    if office_installed:
        o_ok = all(_asr_state(facts, k) == "block" for k in ("office_child", "office_exec_content", "office_inject"))
        R.add("E8-UAH-OFFICE-ASR", "app_hardening", 2, "Office blocked from creating child processes, executable content and injecting code",
              "PASS" if o_ok else "FAIL", ", ".join(f"{k}={_asr_state(facts, k)}" for k in ("office_child", "office_exec_content", "office_inject")),
              "" if o_ok else "Enable these three ASR rules in Block mode (test in Audit first).", fix_id="" if o_ok else "WIN-ASR")
        ole = facts.get("office_policies") or []
        ole_ok = any(p.get("packager_prompt") == 2 for p in ole)
        R.add("E8-UAH-OLE", "app_hardening", 2, "Office prevents activation of OLE packages", "PASS" if ole_ok else "FAIL",
              "PackagerPrompt policy.", "" if ole_ok else "Group Policy: Office 'Packager Prompt' = Disable all.", ref="office")
    pdf_apps = [n for n in names if re.search(r"Acrobat|Adobe Reader|Foxit|PDF-XChange|Nitro", n, re.I)]
    if pdf_apps:
        p_ok = _asr_state(facts, "pdf_child") == "block"
        R.add("E8-UAH-PDF", "app_hardening", 2, "PDF software blocked from creating child processes", "PASS" if p_ok else "FAIL",
              f"ASR 'Block Adobe Reader from creating child processes': {_asr_state(facts, 'pdf_child')}",
              "" if p_ok else "Enable the ASR rule and Adobe Protected Mode / Enhanced Security.", fix_id="" if p_ok else "WIN-ASR")
    psl = facts.get("ps_logging") or {}
    logs_ok = psl.get("script_block") == 1 and psl.get("module") == 1
    R.add("E8-UAH-PSLOG", "app_hardening", 2, "PowerShell module and script block logging on", "PASS" if logs_ok else "FAIL",
          f"ScriptBlock={psl.get('script_block')}, Module={psl.get('module')}, Transcription={psl.get('transcription')}",
          "" if logs_ok else "Turn on PowerShell module and script block logging.", fix_id="" if logs_ok else "WIN-PSLOG")
    cmd_ok = facts.get("cmdline_logging") == 1 and "Success" in ac_log
    R.add("E8-UAH-CMDLINE", "app_hardening", 2, "Command line process creation events logged", "PASS" if cmd_ok else "FAIL",
          f"IncludeCmdLine={facts.get('cmdline_logging')}, Process Creation auditing={ac_log}",
          "" if cmd_ok else "Enable process creation auditing with command lines.", fix_id="" if cmd_ok else "WIN-CMDLINE")
    R.add("E8-UAH-CENTRAL", "app_hardening", 2, "Event logs are centrally collected and protected", "MANUAL",
          f"Security log size: {facts.get('security_log_max_mb')} MB",
          "Forward Windows event logs to a SIEM / log server (Windows Event Forwarding, Sentinel, Wazuh, etc.).")
    feats = facts.get("features") or {}
    ps2 = any(feats.get(k) == "Enabled" for k in ("MicrosoftWindowsPowerShellV2Root", "MicrosoftWindowsPowerShellV2"))
    R.add("E8-UAH-PS2", "app_hardening", 3, "Windows PowerShell 2.0 disabled or removed", "FAIL" if ps2 else "PASS",
          f"PowerShell 2.0 feature: {feats.get('MicrosoftWindowsPowerShellV2Root')}",
          "Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root" if ps2 else "",
          fix_id="WIN-PS2" if ps2 else "")
    nf3 = feats.get("NetFx3") == "Enabled"
    R.add("E8-UAH-NET35", "app_hardening", 3, ".NET Framework 3.5 (2.0/3.0) disabled or removed", "FAIL" if nf3 else "PASS",
          f"NetFx3: {feats.get('NetFx3')}", "Remove .NET 3.5 if no application needs it." if nf3 else "")
    clm = str(facts.get("ps_lockdown")) == "4" or wdac_enf
    R.add("E8-UAH-CLM", "app_hardening", 3, "PowerShell uses Constrained Language Mode", "PASS" if clm else "FAIL",
          "Enforced by WDAC/AppLocker script rules." if clm else "No WDAC/AppLocker script enforcement found.",
          "" if clm else "Enforce WDAC or AppLocker script rules; PowerShell then runs in Constrained Language Mode.")

    # ======================= Regular backups
    bk = facts.get("backup") or {}
    agents = facts.get("backup_agents") or []
    last_bk = _days_since(bk.get("wbadmin_last"), today)
    if agents or last_bk is not None:
        ok = agents or (last_bk is not None and last_bk <= 7)
        R.add("E8-BAK-PERFORMED", "backups", 1, "Backups are being performed", "PASS" if ok else "WARN",
              f"Backup software: {', '.join(agents) or 'none'}; last Windows Server Backup: {bk.get('wbadmin_last') or 'never'}",
              "" if ok else "Run backups at least daily for important data.")
    else:
        R.add("E8-BAK-PERFORMED", "backups", 1, "Backups are being performed", "MANUAL",
              f"No backup software detected on this computer. Shadow copies: {bk.get('shadow_copies')}",
              "Confirm this computer's data is backed up (or install a backup agent).")
    R.add("E8-BAK-RESTORE", "backups", 1, "Restores are tested in disaster recovery exercises", "MANUAL", "",
          "Test restoring data, applications and settings at least once a year.")
    R.add("E8-BAK-ACCESS", "backups", 1, "Unprivileged users cannot access other users' backups or delete backups", "MANUAL", "",
          "Keep backups in a separate system/account with immutable or offline copies.")
    R.add("E8-BAK-IMMUTABLE", "backups", 3, "Backup administrators cannot delete backups during the retention period", "MANUAL", "",
          "Use immutable (WORM / object-lock) backup storage.")

    # ======================= Other ASD Windows hardening
    d = facts.get("defender") or {}
    av_ok = d.get("realtime") or bool([a for a in facts.get("third_party_av") or [] if "Defender" not in a])
    R.add("WIN-AV", "os_hardening", None, "Antivirus real-time protection on", "PASS" if av_ok else "FAIL",
          f"Defender real-time: {d.get('realtime')}; other AV: {', '.join(facts.get('third_party_av') or []) or 'none'}",
          "" if av_ok else "Turn on Microsoft Defender real-time protection.", ref="win")
    if d.get("realtime"):
        R.add("WIN-TAMPER", "os_hardening", None, "Defender tamper protection on", "PASS" if d.get("tamper") else "WARN",
              f"IsTamperProtected={d.get('tamper')}", "" if d.get("tamper") else "Turn on Tamper Protection in Windows Security.", ref="win")
        R.add("WIN-PUA", "os_hardening", None, "Potentially unwanted app blocking on", "PASS" if d.get("pua") == 1 else "WARN",
              f"PUAProtection={d.get('pua')}", "" if d.get("pua") == 1 else "Set-MpPreference -PUAProtection Enabled",
              fix_id="" if d.get("pua") == 1 else "WIN-DEFENDER", ref="win")
        R.add("WIN-NETPROT", "os_hardening", None, "Defender network protection on", "PASS" if d.get("network_protection") == 1 else "WARN",
              f"EnableNetworkProtection={d.get('network_protection')}",
              "" if d.get("network_protection") == 1 else "Set-MpPreference -EnableNetworkProtection Enabled",
              fix_id="" if d.get("network_protection") == 1 else "WIN-DEFENDER", ref="win")
        others = [k for k in ("email_exec", "lsass", "obfuscated_scripts", "js_vbs_launch", "ransomware", "wmi_persistence",
                              "usb_untrusted", "comm_child") if _asr_state(facts, k) != "block"]
        R.add("WIN-ASR-OTHER", "os_hardening", None, "Other recommended ASR rules in block mode", "PASS" if not others else "WARN",
              ("Not blocking: " + ", ".join(others)) if others else "All recommended rules block.",
              "Enable the remaining ASR rules (audit first, then block)." if others else "", fix_id="WIN-ASR" if others else "", ref="win")
    fw = facts.get("firewall") or []
    off = [p["name"] for p in fw if not p.get("enabled")]
    R.add("WIN-FIREWALL", "os_hardening", None, "Windows Firewall on for all profiles", "FAIL" if off else "PASS",
          ("Off: " + ", ".join(off)) if off else "On for all profiles.", "Set-NetFirewallProfile -All -Enabled True" if off else "",
          fix_id="WIN-FIREWALL" if off else "", ref="win")
    smb1 = (facts.get("smb") or {}).get("smb1_server") or feats.get("SMB1Protocol") == "Enabled"
    R.add("WIN-SMB1", "os_hardening", None, "SMBv1 disabled", "FAIL" if smb1 else "PASS", f"SMB1 enabled: {bool(smb1)}",
          "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol" if smb1 else "", fix_id="WIN-SMB1" if smb1 else "", ref="win")
    smb = facts.get("smb") or {}
    sign_ok = smb.get("server_signing") == 1 and smb.get("client_signing") == 1
    R.add("WIN-SMBSIGN", "os_hardening", None, "SMB signing always required", "PASS" if sign_ok else "WARN",
          f"server={smb.get('server_signing')}, client={smb.get('client_signing')}",
          "" if sign_ok else "Require SMB signing (check old NAS devices still work).", fix_id="" if sign_ok else "WIN-SMBSIGN", ref="win")
    R.add("WIN-LLMNR", "os_hardening", None, "LLMNR disabled (stops credential-relay attacks)", "PASS" if facts.get("llmnr") == 0 else "FAIL",
          f"EnableMulticast={facts.get('llmnr')}", "" if facts.get("llmnr") == 0 else "Group Policy: Turn off multicast name resolution.",
          fix_id="" if facts.get("llmnr") == 0 else "WIN-LLMNR", ref="win")
    ar = facts.get("autorun") or {}
    ar_ok = ar.get("no_drive_type") == 255 and ar.get("no_autorun") == 1
    R.add("WIN-AUTORUN", "os_hardening", None, "AutoRun/AutoPlay off for all drives", "PASS" if ar_ok else "FAIL",
          f"NoDriveTypeAutoRun={ar.get('no_drive_type')}, NoAutorun={ar.get('no_autorun')}",
          "" if ar_ok else "Turn off AutoPlay for all drives.", fix_id="" if ar_ok else "WIN-AUTORUN", ref="win")
    rdp = facts.get("rdp") or {}
    if rdp.get("deny") == 0:
        R.add("WIN-RDP-NLA", "os_hardening", None, "Remote Desktop requires Network Level Authentication",
              "PASS" if rdp.get("nla") == 1 else "FAIL", f"UserAuthentication={rdp.get('nla')}",
              "" if rdp.get("nla") == 1 else "Require NLA for RDP and never expose port 3389 to the internet.",
              fix_id="" if rdp.get("nla") == 1 else "WIN-RDPNLA", ref="win")
    bl = facts.get("bitlocker")
    bl_on = bool(bl) and bl.get("protection") == "On"
    R.add("WIN-BITLOCKER", "os_hardening", None, "System drive encrypted with BitLocker", "PASS" if bl_on else ("WARN" if server else "FAIL"),
          f"BitLocker: {bl}", "" if bl_on else "Turn on BitLocker (XTS-AES 256) for the system drive.", ref="win")
    sb = facts.get("secure_boot")
    R.add("WIN-SECUREBOOT", "os_hardening", None, "Secure Boot on", "PASS" if sb else "WARN", f"Secure Boot: {sb}",
          "" if sb else "Enable Secure Boot in UEFI firmware settings.", ref="win")
    acc = facts.get("net_accounts") or {}

    def num(k):
        v = acc.get(k, "")
        m = re.match(r"\d+", v)
        return int(m.group()) if m else None
    minlen = num("Minimum password length")
    R.add("WIN-PWLEN", "os_hardening", None, "Minimum password length at least 15 characters (ASD)",
          "PASS" if (minlen or 0) >= 15 else "FAIL", f"Minimum password length: {minlen}",
          "" if (minlen or 0) >= 15 else "Set minimum password length to 15+ (passphrases). Use Group Policy for domain accounts.",
          fix_id="" if (minlen or 0) >= 15 else "WIN-ACCOUNTS", ref="win")
    lock = num("Lockout threshold")
    R.add("WIN-LOCKOUT", "os_hardening", None, "Account locks after 5 bad passwords", "PASS" if lock and lock <= 5 else "FAIL",
          f"Lockout threshold: {acc.get('Lockout threshold')}", "" if lock and lock <= 5 else "net accounts /lockoutthreshold:5 /lockoutwindow:15",
          fix_id="" if lock and lock <= 5 else "WIN-ACCOUNTS", ref="win")
    it = (facts.get("uac") or {}).get("inactivity_timeout")
    R.add("WIN-SCREENLOCK", "os_hardening", None, "Screen locks after 15 minutes of inactivity",
          "PASS" if it and 0 < int(it) <= 900 else "WARN", f"InactivityTimeoutSecs={it}",
          "" if it and 0 < int(it) <= 900 else "Set 'Interactive logon: Machine inactivity limit' to 900 seconds.",
          fix_id="" if it and 0 < int(it) <= 900 else "WIN-SCREENLOCK", ref="win")
    ap = facts.get("auditpol") or {}
    want = ["Logon", "Account Lockout", "User Account Management", "Security Group Management", "Audit Policy Change",
            "Sensitive Privilege Use", "Process Creation"]
    missing = [w for w in want if "Success" not in ap.get(w, "") and "Failure" not in ap.get(w, "")]
    R.add("WIN-AUDITPOL", "os_hardening", None, "Security auditing on for logons, account changes, privilege use",
          "PASS" if not missing else "FAIL", ("Not audited: " + ", ".join(missing)) if missing else "Key categories audited.",
          "Enable these audit subcategories." if missing else "", fix_id="WIN-AUDITPOL" if missing else "", ref="win")
    mb = facts.get("security_log_max_mb") or 0
    R.add("WIN-LOGSIZE", "os_hardening", None, "Security event log large enough (>= 1 GB recommended)", "PASS" if mb >= 1024 else "WARN",
          f"{mb} MB", "" if mb >= 1024 else "wevtutil sl Security /ms:1073741824", fix_id="" if mb >= 1024 else "WIN-LOGSIZE", ref="win")
    return R


def run():
    return evaluate(collect())
