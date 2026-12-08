# AttackGuard user manual

Version 0.2 · Windows, Linux, macOS

AttackGuard watches your computers for attacks and helps you protect them:

- It **detects** password guessing (SSH, RDP, Windows logons), password spraying, break-ins after guessing,
  port scans, web attacks (SQL injection, XSS, path traversal, command injection, Log4Shell, web shells),
  new admin accounts, cleared security logs, risky admin commands and tampered files.
- It **responds** by preparing (or, if you allow it, applying) a firewall block for each attacker.
- It **hardens** the computer against the Australian Signals Directorate (ASD) **Essential Eight** and the ASD
  hardening guides. It shows your maturity level for each strategy and the exact fix, and can apply safe
  fixes for you, with undo.
- It **shows everything** on one local dashboard and can send alerts by email or to Teams/Slack.

![Dashboard](images/01-dashboard.png)

---

## 1. Requirements

| | Supported |
|---|---|
| Windows | Windows 10 / 11, Windows Server 2016 – 2025 (64-bit) |
| macOS | macOS 14 Sonoma or newer on Apple Silicon; macOS 15 or newer on Intel |
| Linux | Ubuntu 20.04+, Debian 10+, RHEL / Rocky / Alma / Oracle 8+, Amazon Linux 2023, most other systemd distros |
| Rights | Administrator (Windows) or root/sudo (Linux, macOS), to read security logs |
| Disk / memory | about 20 MB disk, about 30 MB memory |

You do not need Python or any other software. The installers include everything.

## 2. Install

### Windows
1. Run `AttackGuard-0.2.0-windows-x64-setup.exe` and accept the licence.
2. Leave **"Turn on the Windows logging AttackGuard needs"** ticked. This switches on logon auditing and firewall drop logging.
3. Click **Install**. AttackGuard starts as the Windows service **AttackGuard** and runs its first ASD check.

For many PCs (Intune, GPO, RMM tools), install silently:
```
AttackGuard-0.2.0-windows-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

### macOS
Open `AttackGuard-0.2.0-macos-arm64.pkg` (Apple Silicon) or `...-x86_64.pkg` (Intel) and follow the installer.

### Linux
```bash
# Debian / Ubuntu
sudo apt install ./attackguard_0.2.0_amd64.deb
# RHEL / Rocky / Alma / Fedora
sudo dnf install ./attackguard-0.2.0-1.x86_64.rpm
# any other distribution
tar xzf attackguard-0.2.0-linux-x86_64.tar.gz && sudo ./attackguard-0.2.0-linux-x86_64/install.sh
```

![Install on Ubuntu](images/12-terminal-install.png)

After installing, AttackGuard runs in the background. It starts with the computer and restarts itself if it stops.

## 3. First five minutes

1. **Open the dashboard.** Windows: Start menu > **AttackGuard Dashboard**. Linux/macOS: `sudo attackguard open`.
    The dashboard is locked to administrators. If you open http://127.0.0.1:8088 directly, you see this page:

    ![Locked dashboard](images/04-dashboard-locked.png)

2. **Check your ASD Essential Eight score.** Windows: Start menu > **AttackGuard ASD Hardening Report**.
    Linux/macOS: `sudo attackguard harden`. See section 6.
3. **Try the demo** to see what real attacks look like (this changes nothing on your computer):

        attackguard demo --out demo
        attackguard dashboard --db demo/demo.db --open

4. **Set up alerts** by email or Teams/Slack (section 8).
5. **Decide on automatic blocking** (section 5). It is off by default.

## 4. The dashboard

| Area | What it shows |
|---|---|
| Counters | Open alerts by severity, and how many different attacker IPs |
| Top attacking IPs | Which addresses attacked most |
| Attack types | What kinds of attack were seen |
| Alerts | Every alert with time, severity, what happened, the attacker IP and account, the MITRE ATT&CK technique and the log line as evidence. Filter by severity or text. Click **Resolve** when handled. |
| ASD Essential Eight | Your maturity level for each strategy from the last check, with a link to the full report |
| Blocked / suggested blocks | Every attacker AttackGuard blocked or suggests blocking |

![Alerts](images/03-dashboard-alerts.png)

### What to do with each alert

| Alert | Severity | What to do |
|---|---|---|
| Successful login after failures | Critical | Treat the account as compromised. Reset its password, sign the user out, check what was done, block the IP. |
| Web attack: command injection / web shell / Log4Shell | Critical | Check the web server for new files and processes. Patch the application. Block the IP. |
| Security log cleared | Critical | Someone may be hiding their tracks. Investigate the machine. |
| Brute force / password spraying | High | Block the IP (automatic mode does this). Make sure the targeted accounts have strong passwords and MFA. |
| New user / added to admin group | High | Confirm it was planned. If not, disable the account and investigate. |
| Risky admin command | High | Confirm with the admin who ran it. |
| File modified / new script in web folder | High | Confirm the change was planned. A new `.php`/`.aspx` file can be a web shell. |
| Security setting weakened | High/Medium | A setting that passed the ASD check now fails. Fix it and find out who changed it. |
| Port scan / web scanner / probing | Medium | Usually automated internet noise. Make sure only the needed ports are open. |
| Login outside work hours / direct admin login | Low/Medium | Check that it was expected. |

## 5. Blocking attackers

Settings are in the `response` section of the settings file (section 8).

| `mode` | What happens |
|---|---|
| `"off"` | Detect and alert only |
| `"suggest"` (default) | AttackGuard writes the firewall command to `blocklist-commands.txt` and lists the IP on the dashboard. Nothing changes until you act. |
| `"auto"` | AttackGuard blocks high and critical attackers on the computer's firewall straight away (Windows Firewall, ufw, firewalld, iptables or macOS pf) |

**Before turning on `auto`, add your own office, VPN and monitoring IP addresses to `allowlist`.**
AttackGuard never blocks private (LAN) addresses, loopback, or anything on the allowlist.

To remove blocks:
```
attackguard unblock 203.0.113.7      # one address
attackguard unblock --all            # every block AttackGuard added
```

![Live attack blocked and unblocked](images/11-terminal-live-attack.png)

## 6. ASD Essential Eight and hardening

```
attackguard harden                 # check this computer, print the result, save the HTML report
attackguard harden --html report.html
attackguard harden --list-fixes    # automatic fixes available on this OS
attackguard harden --fix safe      # apply every low-risk fix (asks first)
attackguard harden --fix WIN-PSLOG,WIN-LLMNR
attackguard harden --undo          # put back everything AttackGuard changed
```

The background service repeats the check every 24 hours. If a setting that passed now fails, you get a
**"Security setting weakened"** alert, because attackers often switch off protections.

![Windows report](images/05-report-windows.png)

### How to read the report

- **ML0 – ML3** is the Essential Eight maturity level that this computer meets for each strategy, based on the
  automated checks. An asterisk (\*) means the next level depends on something you must confirm yourself.
- **PASS / FAIL / WARN** are automated results. **MANUAL** items, such as MFA on Microsoft 365 or backup restore
  tests, cannot be seen from one computer, so you need to confirm them. **n/a** means the item does not apply,
  for example Office macros on a computer without Office.
- Each failed item has **How to fix**. Where AttackGuard can fix it for you, it shows the command, for example `attackguard harden --fix WIN-PSLOG`.

![Office macro checks](images/06-report-windows-macros.png)

> The result is an *indicative self-assessment* for one computer. It helps you prepare for an Essential Eight
> assessment, but it does not replace a formal assessment under the ASD assessment process guide.

### What is checked

| Strategy | Windows | Linux | macOS |
|---|---|---|---|
| Patch applications | Unsupported Office/Flash/Java/Silverlight, Office auto-update | Pending package updates | App Store auto-update |
| Patch operating systems | Windows version still supported (edition-aware), days since last cumulative update, Windows Update on, ML3 latest release | Distro end of life, pending security updates, automatic updates, reboot pending | macOS version supported, pending updates, automatic updates |
| Multi-factor authentication | Windows Hello for Business; online MFA (manual) | SSH MFA (FIDO2/PAM) | manual |
| Restrict admin privileges | Admin count, inactive accounts (45 days), LAPS, UAC, Credential Guard, memory integrity, LSA protection, Remote Credential Guard | Extra root accounts, sudo NOPASSWD, root SSH login, inactive accounts | Admin count, sudo NOPASSWD |
| Application control | WDAC / AppLocker / Smart App Control, DLL rules, Microsoft block rules, vulnerable driver blocklist, execution logging | fapolicyd, SELinux/AppArmor, noexec temp folders | Gatekeeper, allowlisting (manual) |
| Office macros | Macros disabled/signed-only by policy, internet macros blocked, AV scanning, Win32 API ASR rule | n/a | Office for Mac macro policy |
| User application hardening | IE11 removed, Java, ad blocking, browser policies, Office/PDF ASR rules, OLE, PowerShell logging, command-line logging, PowerShell 2.0, .NET 3.5, Constrained Language Mode | Browser policies, ad blocking, auditd execve logging, central logging | Browser policies, central logging |
| Regular backups | Backup software, Windows Server Backup recency; restore tests (manual) | Backup tools scheduled | Time Machine recency |
| ASD hardening extras | Defender, tamper protection, ASR rules, firewall, SMBv1, SMB signing, LLMNR, AutoRun, RDP NLA, BitLocker, Secure Boot, 15-character passwords, lockout after 5, screen lock 15 min, audit policy, log size, WDigest, NTLMv2, anonymous access, cached logons | sysctl kernel settings, SSH settings, firewall, auditd, time sync, disk encryption, empty passwords, su restriction, journald | SIP, FileVault, firewall + stealth, guest, auto-login, remote login, screen sharing, screen lock |

### Automatic fixes

Every fix saves the old value first. `attackguard harden --undo` restores everything, or `--undo ID` restores one fix.

| Risk | Windows | Linux | macOS |
|---|---|---|---|
| **safe** | WIN-WDIGEST, WIN-LLMNR, WIN-AUTORUN, WIN-PSLOG, WIN-CMDLINE, WIN-AUDITPOL, WIN-LOGSIZE, WIN-DRIVERBLOCK, WIN-ANON, WIN-SCREENLOCK, WIN-RDPNLA, WIN-ASR (adds rules in **audit** mode only) | LNX-SYSCTL | MAC-FIREWALL, MAC-AUTOUPDATE, MAC-GUEST, MAC-GATEKEEPER |
| **moderate** (test on one machine first) | WIN-LSAPPL, WIN-SMBSIGN, WIN-SMB1, WIN-PS2, WIN-IE11, WIN-DEFENDER, WIN-FIREWALL, WIN-ACCOUNTS | LNX-SSH (checked with `sshd -t`; root login is only disabled if another admin exists), LNX-AUDIT, LNX-AUTOUPDATE, LNX-SHM | |

![Fix and undo](images/15-terminal-fix-undo.png)

Some ASD items need central management and cannot be set from one computer. These include application
control policies, Office macro policies for every user, browser policies and MFA. Use Group Policy, Intune or
your MDM for them; the report tells you which setting to use.

## 7. Background service

| | Windows | Linux | macOS |
|---|---|---|---|
| Service | `AttackGuard` (Services app) | `systemctl status attackguard` | `sudo launchctl print system/com.attackguard.agent` |
| Restart after changing settings | Services > AttackGuard > Restart | `sudo systemctl restart attackguard` | `sudo launchctl kickstart -k system/com.attackguard.agent` |
| Service log | `C:\ProgramData\AttackGuard\logs` | `journalctl -u attackguard` | `/Library/Logs/AttackGuard/attackguard.log` |

## 8. Settings

| OS | Settings file |
|---|---|
| Windows | `C:\ProgramData\AttackGuard\attackguard.json` |
| Linux | `/etc/attackguard/attackguard.json` |
| macOS | `/Library/Application Support/AttackGuard/attackguard.json` |

Main settings:

```json
{
  "allowlist": ["127.0.0.0/8", "203.0.113.10/32"],
  "sources": [ { "name": "auth", "type": "linux_auth", "path": "/var/log/auth.log" } ],
  "detection": { "bruteforce_failures": 5, "bruteforce_window_seconds": 300, "portscan_distinct_ports": 10,
                 "work_hours_utc": [6, 20] },
  "alerts": {
    "min_severity_to_send": "high",
    "email":   { "enabled": true, "smtp_host": "smtp.office365.com", "smtp_port": 587, "username": "alerts@yourco.com",
                 "from": "alerts@yourco.com", "to": ["it@yourco.com"] },
    "webhook": { "enabled": true }
  },
  "response": { "mode": "suggest", "min_severity": "high" },
  "hardening": { "interval_hours": 24 },
  "file_integrity": { "paths": ["/etc", "/var/www"] }
}
```

Keep secrets out of the file. Put them in environment variables for the service:
`ATTACKGUARD_SMTP_PASSWORD` (email password) and `ATTACKGUARD_WEBHOOK_URL` (Teams/Slack incoming-webhook URL).
On Linux put them in `/etc/attackguard/attackguard.env` (mode 600).

**Log sources** (`type`): `windows_eventlog`, `firewall` (Windows Firewall, ufw, iptables, firewalld), `linux_auth`,
`web_access` (nginx/Apache), `macos_unified`, `windows_csv`. Add one entry per log file.

After planned changes to watched files, run `attackguard baseline` so they are not reported as tampering.

## 9. Command reference

| Command | Purpose |
|---|---|
| `attackguard open` | Open the dashboard (as admin) |
| `attackguard harden [--fix ...] [--undo]` | ASD Essential Eight check and fixes |
| `attackguard scan` | Check the logs once now |
| `attackguard watch` | Run continuously (the service does this) |
| `attackguard audit` | Quick weak-settings check |
| `attackguard baseline` | Record important files for tamper detection |
| `attackguard unblock IP` / `--all` | Remove blocks AttackGuard added |
| `attackguard demo --out DIR` | Run on built-in sample attacks |
| `attackguard init --system` | Re-create the default settings file |
| `attackguard --version` | Show the version |

## 10. Upgrade and uninstall

**Upgrade:** install the newer package over the old one. Your settings and history are kept.

**Uninstall:** removes the program and the service, and **removes every firewall block AttackGuard added**.
Hardening fixes stay in place, because they protect you. Run `attackguard harden --undo` first if you want them reversed.

| OS | Uninstall |
|---|---|
| Windows | Settings > Apps > AttackGuard > Uninstall (asks whether to delete settings and history) |
| macOS | `sudo /usr/local/attackguard/uninstall.sh` (add `--purge` to delete settings and history) |
| Debian/Ubuntu | `sudo apt remove attackguard` (keeps settings) or `sudo apt purge attackguard` |
| RHEL family | `sudo dnf remove attackguard` |
| tar.gz install | `sudo /opt/attackguard/uninstall.sh [--purge]` |

![Uninstall](images/13-terminal-uninstall.png)

## 11. Troubleshooting

| Problem | Fix |
|---|---|
| "cannot read /var/log/…" | That log does not exist on this system. Edit `sources` to the right path, or disable it with `"enabled": false`. |
| No Windows logon alerts | Logon auditing is off. Run `auditpol /set /subcategory:"Logon" /success:enable /failure:enable` or reinstall with the logging option ticked. |
| No port-scan alerts | Firewall drop logging is off. Windows: `Set-NetFirewallProfile -All -LogBlocked True`; Ubuntu: `sudo ufw logging on`; macOS: turn on firewall stealth mode. |
| Dashboard says "locked" | Open it with `sudo attackguard open` or the Start menu shortcut, not by typing the address. |
| Port 8088 already used | Change `dashboard.port` in the settings file and restart the service. |
| A legitimate address was blocked | `attackguard unblock <ip>`, then add it to `allowlist`. |
| Too many alerts for one IP | Alerts for the same attacker and rule are grouped for 15 minutes (`alert_cooldown_seconds`). |
| `attackguard harden` says "collecting Windows settings took longer than 5 minutes" | Something on this PC answered too slowly (often a backup or security tool). Run it again. To see which part is slow, open PowerShell as Administrator and run `$env:ATTACKGUARD_TRACE=1; attackguard harden`: each section prints the time it started. Send that output to support. |
| Check a Windows PC without installing AttackGuard on it | On that PC, as Administrator: `powershell -ExecutionPolicy Bypass -File windows_collect.ps1 > facts.json` (the script is `C:\Program Files\AttackGuard\_internal\attackguard\harden\windows_collect.ps1` on a PC with AttackGuard). Copy `facts.json` to a computer with AttackGuard and run `attackguard harden --facts facts.json --platform windows --html report.html`. |

## 12. Privacy and security

- AttackGuard sends no data to the vendor. Alerts go only to the email address or webhook you set.
- The dashboard is only reachable from the computer itself (127.0.0.1) and needs an administrator key.
- Settings, history and the key can only be read by administrators (Windows) or root (Linux/macOS).
- See [SECURE-BY-DESIGN.md](SECURE-BY-DESIGN.md) for how AttackGuard follows ASD's Secure by Design guidance.

AttackGuard adds to antivirus/EDR, patching, MFA and backups. It does not replace them.

---

## 13. AttackGuard Pro (paid edition)

AttackGuard comes in two editions that work together:

| | **AttackGuard Standard** (this manual, sections 1 to 12) | **AttackGuard Pro** (paid add-on) |
|---|---|---|
| What it is | The app you install first and try | A second, separate agent written in Rust, installed next to Standard |
| Detects | Attacks in logs, scans, web attacks, tampered files | Ransomware as it happens, backup wiping, tampering with the agent, programs talking to known-bad addresses |
| Responds | Blocks attacker IP addresses | **Kills** the ransomware process, **isolates** the machine from the network |
| Hardening | ASD Essential Eight check and fixes | (uses Standard's) |
| Console | Shows as a machine | Shows on the **same machine row** as "Standard + Pro", with its own alerts and an Isolate button |
| Licence | Free | Licence file from AttackGuard |

You do not need to remove Standard to add Pro. Pro without a licence only detects and alerts, so a customer
can see it working before paying. Full details: [PRO-AGENT.md](PRO-AGENT.md).

![Pro agent stops a ransomware simulation](images/30-pro-ransomware-stopped.png)

### 13.1 Upgrade a machine from Standard to Pro

1. Keep AttackGuard Standard installed and connected to your console (section on the console: `attackguard agent enroll`).
2. Copy the Pro agent for that OS to the machine (`attackguard-pro` / `attackguard-pro.exe`) and the licence file you received (`licence.json`).
3. Open a terminal **as Administrator** (Windows) or use `sudo` (Linux/macOS), go to the folder with the files, and run:
   ```
   attackguard-pro install
   attackguard-pro license install licence.json
   attackguard-pro enroll <token>
   attackguard-pro protect set-password "<a long password only IT knows>"
   attackguard-pro protect lock
   ```
   The token comes from the console's **Add machines** page, the same as for Standard. Use a new token: tokens are one-use.
4. Restart the service so the licence is used: `sudo systemctl restart attackguard-pro` (Linux),
   `sudo launchctl kickstart -k system/com.attackguard.pro` (macOS), or reboot (Windows: only SYSTEM may stop the service).
5. Check it: `attackguard-pro status` shows `"tier": "pro"`, the sensors in use and the console connection.
   In the console the machine's **Edition** column now says **Standard + Pro**.

### 13.2 Prove it works (safe ransomware test)

Run this on the machine, as Administrator/root, into a folder the agent protects (by default every user's
folders: `C:\Users`, `/Users`, `/home`):

```
attackguard-pro simulate --dir C:\Users\Public\ag-test          (Windows)
sudo attackguard-pro simulate --dir /home/ag-test                (Linux)
sudo attackguard-pro simulate --dir /Users/Shared/ag-test        (macOS)
```

It creates 60 dummy documents and starts a fake encryptor that overwrites them with random bytes and renames
them. It only touches the files it created, and deletes them afterwards. Expected result:

`PASS: the agent stopped the encryptor after 6 of 60 files.` and a critical alert "Ransomware behaviour stopped"
in `attackguard-pro alerts` and in the console. Without a licence you see `NOT STOPPED` and the alert says "detected".

### 13.3 Everyday commands

| Task | Command |
|---|---|
| What is the agent doing | `attackguard-pro status` |
| Recent alerts | `attackguard-pro alerts -n 20` |
| Check nobody edited or deleted alerts | `attackguard-pro verify-journal` |
| Licence details and expiry | `attackguard-pro license show` |
| Isolate this machine now (only the console stays reachable) | `attackguard-pro isolate on` |
| End isolation | `attackguard-pro isolate off --password "<password>"`, or the **Release** button in the console |
| Allow a backup tool that writes many encrypted files | add its name to `ransomware.allow_exes` in `config.json`, restart the service |
| Upgrade the Pro agent | `attackguard-pro protect unlock --password "<password>"`, then run the new version's `install`, then `protect lock` |
| Remove the Pro agent | `attackguard-pro uninstall --password "<password>"` (add `--purge` to delete alerts, keys and licence) |

`config.json` is in `C:\ProgramData\AttackGuardPro`, `/var/lib/attackguard-pro` or `/Library/Application Support/AttackGuardPro`.

### 13.4 What happens on an alert

| Alert | What it means | What the agent did (with licence) | What you do |
|---|---|---|---|
| Ransomware behaviour stopped | A program encrypted or renamed many of your files quickly, or touched a decoy file | Killed the program and the programs it started | Do not restart the program. Check the files listed in the alert's evidence; restore them from backup. Isolate the machine and call IT if you do not know the program. |
| Attempt to destroy backups | A command tried to delete shadow copies / backups (a ransomware first step) | Killed it | Treat the machine as compromised: isolate it and investigate. |
| Attempt to tamper with AttackGuard Pro | Something changed the agent's files or settings | Killed it (unless you unlocked for maintenance) | If it was not your IT team, isolate the machine. |
| ... connected to a known-bad address | A program connected to an address on the console's threat list | Alert only | Find out what the program is; isolate if unknown. |
| AttackGuard Pro binary was modified | The agent file does not match the signed release | Alert only | Reinstall from the official download. |

### 13.5 Limits you should know

- Pro stops ransomware **after** it has encrypted a handful of files (8 to 14 of 60 in tests on Windows and Linux, about 20 on macOS); keep backups.
- An administrator or root user with enough effort can still disable any agent that has no kernel driver,
  including this one. Every attempt raises a critical alert, and the console shows a machine that goes silent.
- On macOS the best sensor (Apple Endpoint Security) needs an entitlement Apple grants to the vendor. Until the
  release build has it, macOS uses a slower fallback sensor (`status` shows which one runs).
