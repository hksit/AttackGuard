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
On its own, AttackGuard does not block private (LAN) addresses, loopback, or anything on the allowlist.
If an attacker is **inside your network** (a compromised PC or device), use the AttackGuard Console: it can block
LAN addresses on every machine and cut a compromised machine off the network. See section 13.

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

### Many machines: the AttackGuard Console

With more than a few machines, set up the **AttackGuard Console**: one web dashboard showing every machine's alerts
and Essential Eight levels, with one-click blocking on all machines and alerts to email, Teams, Slack or your SIEM.
Section 13 shows how to set it up and use it, step by step. The [console guide](CONSOLE.md) has the full reference.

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
| `attackguard agent enroll TOKEN [--name NAME]` | Connect this machine to an AttackGuard Console (section 13) |
| `attackguard agent status` / `sync` / `leave` | Show the console link, check in now, disconnect |
| `attackguard agent release` | Emergency: remove network isolation locally (section 13.7) |
| `attackguard console init` / `add-user` / `token` / `unlock` / `serve` | Run the central AttackGuard Console (section 13) |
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

## 13. AttackGuard Console: protect many machines together

The console is one web page for all your machines. Each machine with AttackGuard reports to it every minute. From
the console you can see every alert, block an attacker on every machine at once, cut a hacked machine off the
network, and send alerts to email, Teams, Slack or your SIEM. Every step below was tested; the results are in the
test report (section 4.9).

![Console overview](images/42-console-overview.png)

### 13.1 Set up the console (once, about 10 minutes)

Use one always-on machine that all your other machines can reach, such as a small Linux VM or a Windows server.

1. Create the console. After `--name`, give the DNS name and the IP address that the other machines will use:

   ```
   sudo attackguard console init --name console.office.local,192.168.1.10
   ```

   On Windows, open a Command Prompt as Administrator and leave out `sudo`.

2. Add yourself as an administrator. Type a password of 12 or more characters (a short sentence is easiest).
   Then add the key it shows to an authenticator app on your phone (Microsoft Authenticator, Google
   Authenticator, 1Password and so on):

   ```
   sudo attackguard console add-user yourname
   ```

3. Start the console as a service:
    * Linux: `sudo systemctl enable --now attackguard-console`
    * Windows: `"C:\Program Files\AttackGuard\attackguard-console-service.exe" install`, then the same with `start`
    * To try it in a terminal first: `sudo attackguard console serve`

4. On the console machine's firewall, open port **8443** to your machines and port **8444** to admin PCs only.
   Never open 8444 to the internet.

5. **Back up** the console folder (`/var/lib/attackguard/console-server` on Linux,
   `C:\ProgramData\AttackGuard\console-server` on Windows). It holds the console's keys.

### 13.2 Sign in

1. Open `https://console.office.local:8444/` in your browser. Until you install the console's certificate (13.3,
   step 2), the browser warns about the certificate. That is expected.
2. Enter your user name, your password and the 6-digit code from your authenticator app.

![Sign in with password and authenticator code](images/40-console-login.png)

A wrong code is refused, even with the right password. After 5 failures the account is locked for 15 minutes.
Another admin can unlock it under **Users**, or on the console machine you can run
`sudo attackguard console unlock yourname`.

![Wrong code refused](images/41-console-login-wrong-code.png)

### 13.3 Add machines

1. Install AttackGuard on the machine as usual (section 2).
2. In the console, open **Add machines**. Choose how many machines the token is for and how long it lasts, then
   press **Create enrolment token**. On the same page you can download the console's CA certificate. Install it as a
   trusted root on admin PCs to stop the browser warning.
3. On the machine, as Administrator or root, run the command the page shows:

   ```
   sudo attackguard agent enroll AG1.xxxxx --name RECEPTION-PC
   ```

   `--name` is optional. Without it, the computer name is used.
4. The machine shows up under **Machines** within a minute. You do not need to restart anything.

![Add machines](images/47-console-add-machines.png)

To roll out to many PCs at once, use `setup.exe /VERYSILENT /ENROLL=AG1.xxxxx` on Windows (Intune, Group Policy
or RMM) or `sudo ATTACKGUARD_ENROLL=AG1.xxxxx ./install.sh` on Linux and macOS.

To check a machine's link, run `sudo attackguard agent status`. It shows the console, the last check-in, the number
of shared blocks and whether the machine is isolated.

![Machines](images/43-console-machines.png)

### 13.4 Work through alerts

1. **Overview** shows open critical and high alerts, the machines that need attention, the top attacking
   addresses, and your ASD Essential Eight level across all machines.
2. **Alerts** lists the alerts from every machine. Filter by severity, or type an IP address, user, machine or
   word in the search box. Press **Resolve** once you have dealt with an alert, or **Resolve all shown**.
3. Click a machine under **Machines** to see its details, its recent alerts, the blocks it has applied and its full
   ASD report.

### 13.5 Block an attacker on every machine

1. On **Overview**, press **Block everywhere** next to an attacking address. Or open **Blocking**, type the
   address and a reason, choose how long, and press **Block on every machine**.
2. Within a minute, each machine adds the block to its own firewall. The machine's page shows "ok" next to each
   block it applied.
3. To undo a block, press **Unblock** on the **Blocking** page. Every machine removes it at its next check-in.

The console refuses to block loopback, the console itself, your own computer and the addresses on your
protected list (13.6), so you cannot lock yourself out.

**Automatic blocking** (on the **Blocking** page): critical attacks, such as a successful login after password
guessing, are blocked on every machine by themselves. So is any address that attacks 2 or more of your machines.
Automatic blocks expire after 168 hours (7 days) unless you change it.

### 13.6 When the attacker is inside your network

An attacker who takes over one PC or device on your network gets a private (LAN) address such as 192.168.1.25.
The console handles this as follows:

* **Inside-network alerts are raised one level.** Password guessing, port scans and break-ins that come from a
  device on your own network show as **"Inside your network: ..."**, and a password-guessing attack from
  inside becomes **critical**. If one inside device attacks 2 or more machines, you get a critical alert:
  "Device X inside your network is attacking N of your machines".
* **New remote logins are reported.** After a 7-day learning period, the first remote login of an account from an
  inside address it has not used before raises an alert (high for admin accounts).
* **LAN addresses can be blocked.** On **Blocking**, under *Attackers inside your network*:
    1. Tick **Allow blocking addresses inside my network** (on by default).
    2. Choose the severity that blocks an inside attacker automatically (critical by default).
    3. Tick **If that device runs AttackGuard, also isolate it from the network automatically** (on by default).
    4. Press **Save blocking rules**.
* **Some addresses are never blocked.** Each machine never blocks its own addresses, its router (gateway) or its
  DNS servers. The console never blocks itself or the PC you are using.
* **Protected list.** Under **Protected addresses (never blocked)**, add your other important devices, one per
  line, such as servers, admin PCs and network gear (`192.168.1.5` or `192.168.1.0/28`). Press **Save blocking
  rules**. The console asks for a **new code from your authenticator app** before it saves the list. The change
  is written to the audit log and raises a high alert. This stops an attacker who has a stolen session from
  quietly adding their own address.

![LAN blocking and protected list](images/46-console-blocking-lan.png)

If someone edits the never-block list (`allowlist`) in a machine's own settings file, the console raises a high
alert, **"Allowlist changed on <machine>"**. Attackers add their own address there so they are never blocked.
Check with whoever changed it.

![Inside-network alerts](images/45-console-alerts-lateral.png)

### 13.7 Isolate a compromised machine

Isolation cuts a machine off the network. It can only talk to the console, so you can still see it and release
it. Use it as soon as you believe a machine is hacked, then investigate.

1. Open **Machines** and click the machine.
2. Under **Contain a compromised machine**, press **Isolate machine** and confirm.
3. Within a minute the machine blocks all other traffic, in and out. Its page shows **"This machine is ISOLATED
   from the network"** and the status the machine reports, such as "isolated since 12:03".
4. When the machine is clean, press **Release from isolation**. It reconnects at its next check-in.

![Isolated machine](images/44-console-machine-isolated.png)

If the auto-isolate setting in 13.6 is ticked, a machine running AttackGuard that attacks others is isolated
automatically. A device without AttackGuard, such as a printer or camera, cannot be isolated. Every machine
blocks it instead.

Isolation uses iptables on Linux, Windows Firewall on Windows (the previous rules are saved and restored on
release) and pf on macOS. Isolation survives a restart of the AttackGuard service.

**Emergency release:** if the console is lost while a machine is isolated, sign in on that machine as
Administrator or root and run:

```
sudo attackguard agent release
```

`attackguard agent leave` also releases isolation, and it disconnects the machine from the console.

### 13.8 What to do with an inside-network alert

| Alert | What to do |
|---|---|
| Inside your network: Brute-force / Successful login after failures | Isolate the source machine (13.7) and change the password of the account it used. Check the target machine for new accounts and changes. |
| Device X inside your network is attacking N machines | Treat it as a hacked device. Isolate it, or unplug it if it has no AttackGuard. |
| Inside your network: Port scan | Find the device (your router's DHCP list shows who has the address). Isolate it unless the scan was a planned IT task. |
| First remote login to ... from ... | Ask the account owner whether it was them. If not, reset the password and isolate the source machine. |
| Allowlist changed / Protected list changed | Confirm with whoever made the change. If no one did, undo it and treat the machine as compromised. |

### 13.9 Alerts to email, Teams, Slack or a SIEM

1. Open **Alerts & feeds**.
2. Turn on a channel and fill in its settings:
    * **Email**: SMTP server and port, user and password, and the address to send from and to.
    * **Teams**: in Teams, create a Workflow from the template "Post to a channel when a webhook request is
     received" and paste its URL.
    * **Slack**: paste an incoming-webhook URL.
    * **Webhook**: any HTTPS address, for example for a ticketing tool.
    * **SIEM (syslog)**: host, port, protocol (UDP, TCP or TLS) and format (CEF or JSON).
3. Choose the minimum severity for each channel.
4. Press **Save & send test** and check that the test message arrives.

Saved passwords and webhook URLs are never shown again; the page shows `********` instead.

![Alert channels](images/48-console-integrations.png)

**Threat-intelligence feeds** are on the same page and are off until you turn one on. Once on, every machine
raises a "Known-bad IP" alert for any contact from a listed address. Check each feed provider's terms before
commercial use.

### 13.10 Users and the audit log

* **Users**: add admins (who can change everything) and viewers (who can see everything and resolve alerts).
  Each new user gets their own authenticator key. You can also unlock a locked account here.
* **Audit log**: every sign-in, failed sign-in, block, isolation, settings change and enrolment, with the user,
  time and address.

![Users](images/49-console-users.png)

![Audit log](images/50-console-audit.png)

### 13.11 Removing a machine

* On the machine's page, press **Revoke machine**. The console refuses it straight away.
* On the machine itself, `sudo attackguard agent leave` disconnects it. It also removes the blocks the console
  added and releases isolation.

### 13.12 Standard and Pro on the same machine

A machine can run the standard AttackGuard agent and, with a Pro licence, the AttackGuard Pro agent as well.
The console shows them as **one machine**:

1. Install and enrol AttackGuard (Standard) as in 13.3.
2. Install AttackGuard Pro on the same machine and enrol it with a token from **Add machines**. Pro finds the
   Standard agent on that machine by itself and tells the console.
3. Under **Machines**, the **Edition** column shows **Standard + Pro**. The machine is counted once, and its open
   alerts include the Pro agent's alerts.
4. Click the machine. The page says "This machine also runs the AttackGuard Pro agent" with a link to the Pro
   agent's own page (its alerts, status and isolation button).

The console only links the two when both report from the same address, so an agent on another machine cannot
attach itself to yours. A Pro agent that is not linked shows as its own row with a **Pro** badge.

![Edition column](images/60-console-machines-editions.png)

![Machine with Standard and Pro](images/61-console-machine-standard-pro.png)

### 13.13 Console troubleshooting

| Problem | Fix |
|---|---|
| `agent enroll` says "certificate does not match the token: possible interception" | The machine reached a different server than the console. Check the DNS name or IP in the token. Do not enrol until it is fixed. |
| `agent enroll` says "token is invalid, used up or expired" | Create a new token under **Add machines**. |
| A machine shows **offline** | Check that it can reach the console on port 8443, then run `sudo attackguard agent sync` on it to see the error. |
| `agent sync` says "401: unknown, revoked or replaced agent certificate" | The machine was revoked or enrolled again elsewhere. Enrol it again with a new token. |
| A machine is isolated and the console is gone | On the machine: `sudo attackguard agent release`. |
| Locked out of the web console | On the console machine: `sudo attackguard console unlock <name>`. To add a new admin: `sudo attackguard console add-user <name>`. |
| A block shows "skipped: allowlisted, protected or private" on a machine | The address is that machine's own address, gateway or DNS server, is on its allowlist, or LAN blocking is off. |
| A block shows "skipped: AttackGuard machine on the console server" | Expected. The console machine keeps the link to an attacking machine open, because that machine is isolated instead. |
| The protected list will not save | Type a **new** code from your authenticator app when asked. A code cannot be used twice. |
| A Pro agent shows as a separate machine | Enrol the Standard agent on that machine first, then restart the Pro agent. Both must reach the console from the same address (not through different proxies or VPNs). |
