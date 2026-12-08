# AttackGuard

Cross-platform attack detection and protection for Windows, Linux and macOS. AttackGuard detects brute-force,
port scans, web attacks and backdoors, blocks attackers, and audits hardening against the **ASD Essential Eight**,
with automatic fixes that can be undone.

## Documentation

| Document | What it is for | Read online | PDF |
|---|---|---|---|
| **Quick start guide** | Install and protect one computer in about 10 minutes | [Read](docs/QUICK-START.md) | [Download](docs/pdf/AttackGuard-Quick-Start.pdf) |
| **User manual** | Every feature, setting and command, with troubleshooting | [Read](docs/USER-MANUAL.md) | [Download](docs/pdf/AttackGuard-User-Manual.pdf) |
| **Test report** | How AttackGuard was tested on Windows, macOS and Linux, with screenshots and logs | [Read](docs/TEST-REPORT.md) | [Download](docs/pdf/AttackGuard-Test-Report.pdf) |
| **Console guide** | Central console: set-up, all machines in one place, block everywhere, isolate a hacked PC, alerts to email/Teams/Slack/SIEM | [Read](docs/CONSOLE.md) | [Download](docs/pdf/AttackGuard-Console-Guide.pdf) |
| **Why AttackGuard** | How it compares with other tools, honestly | [Read](docs/WHY-ATTACKGUARD.md) | [Download](docs/pdf/Why-AttackGuard.pdf) |
| Secure by design | How AttackGuard protects itself | [Read](docs/SECURE-BY-DESIGN.md) | |
| Test evidence | Raw build and test logs behind the test report | [Open](docs/evidence/) | |
| Release checklist | What to do before selling a release | [Read](packaging/RELEASE-CHECKLIST.md) | |

Installers for every system are on the [Releases page](https://github.com/hksit/AttackGuard/releases/latest),
together with these PDFs.

![Dashboard](docs/images/01-dashboard.png)

## What it detects

| Attack | How | Windows | Linux | macOS |
|---|---|:-:|:-:|:-:|
| Password brute-force (SSH, RDP, SMB) | 5+ failed logins from one IP in 5 min | Event 4625 | auth.log / secure | unified log |
| Password spraying | one IP trying 5+ different accounts | yes | yes | yes |
| **Break-in after guessing** (critical) | successful login from an IP that was guessing | Event 4624 | yes | yes |
| Direct admin login (root / Administrator) | remote login as admin | yes | yes | yes |
| Port scans | 10+ ports blocked from one IP in 2 min | Windows Firewall log | ufw / iptables / firewalld | Application Firewall |
| Web attacks | SQL injection, XSS, path traversal, command injection, Log4Shell, web shell access, `.env`/`.git` probes, scanner tools (sqlmap, nikto, nuclei...), 404 floods | IIS* | nginx / Apache | nginx / Apache |
| Backdoor accounts | new user, user added to Administrators / sudo | 4720, 4728/4732/4756 | useradd / usermod | yes |
| Covering tracks (critical) | Security log cleared | Event 1102 | | |
| Risky admin commands | sudo with `curl \| bash`, `/etc/shadow`, firewall off... | | yes | yes |
| File tampering | new / changed / deleted files in configs, startup folders, web roots (new `.php`/`.aspx` = possible web shell) | yes | yes | yes |
| Known-bad IPs | any IP from your threat list file | yes | yes | yes |

\* IIS uses W3C format; nginx/Apache "combined" format is supported now, IIS parsing is planned for a later version.

Each alert has a severity (low / medium / high / critical), the attacker IP, the account, the MITRE ATT&CK
technique, and the log line as evidence.

## ASD Essential Eight hardening

`attackguard harden` checks the computer against the ASD Essential Eight maturity model (November 2023) and the ASD
hardening guides, shows the maturity level (ML0-ML3) for each strategy and how to fix every gap, and writes an HTML report.
`attackguard harden --fix safe` applies low-risk fixes; `attackguard harden --undo` reverses them. The service repeats
the check daily and alerts if a setting gets weaker. See the [user manual](docs/USER-MANUAL.md#6-asd-essential-eight-and-hardening).

![ASD report](docs/images/05-report-windows.png)

## How it protects

1. **Blocks attackers** - for high/critical alerts it prepares the firewall command for your OS
   (`ufw`, `iptables`, `firewalld`, macOS `pf`, Windows `netsh advfirewall`).
   * `"mode": "suggest"` (default): writes the commands to `blocklist-commands.txt`; nothing is changed.
   * `"mode": "auto"`: blocks automatically. It never blocks private/LAN addresses, loopback, or anything in `allowlist`.
     **Put your own office/VPN IPs in `allowlist` before turning on auto.**
2. **Hardening audit** - `python -m attackguard audit` checks the machine for weak settings
   (Windows: firewall, RDP without NLA, SMBv1, Guest account, lockout policy, Defender, logon auditing;
   Linux: SSH root/password login, file permissions, extra root accounts, firewall, exposed databases;
   macOS: firewall, stealth mode, SIP, Gatekeeper, FileVault, Remote Login).
3. **Alerts** - console, `alerts.jsonl`, email (SMTP) and Slack / Teams / any webhook.

## Central console (many machines)

The **AttackGuard Console** shows every Windows, Linux and macOS machine in one web dashboard: all alerts, online
status and ASD Essential Eight levels side by side, with one-click **block everywhere**, automatic blocking of
attackers that hit several machines, alerts to email / Teams / Slack / SIEM (syslog CEF), and threat-intel IP feeds.
Machines connect over mutual TLS; admins sign in with password + authenticator code.
See the [console guide](docs/CONSOLE.md).

```bash
sudo attackguard console init --name console.office.local     # on one always-on machine
sudo attackguard console add-user yourname && sudo systemctl enable --now attackguard-console
sudo attackguard agent enroll AG1.xxxx                          # on each machine (token from the console)
```

![Console](docs/images/43-console-machines.png)

## Install

| OS | Installer | Uninstall |
|---|---|---|
| Windows 10/11, Server 2019+ | `AttackGuard-<ver>-windows-x64-setup.exe` | Settings > Apps > AttackGuard |
| macOS 13+ (Apple Silicon / Intel) | `AttackGuard-<ver>-macos-<arch>.pkg` | `sudo /usr/local/attackguard/uninstall.sh` |
| Debian / Ubuntu | `sudo apt install ./attackguard_<ver>_amd64.deb` | `sudo apt remove attackguard` (`purge` also deletes settings) |
| RHEL / Rocky / Alma / Fedora | `sudo dnf install ./attackguard-<ver>-1.x86_64.rpm` | `sudo dnf remove attackguard` |
| Any Linux | `tar xzf attackguard-<ver>-linux-<arch>.tar.gz && sudo ./attackguard-*/install.sh` | `sudo /opt/attackguard/uninstall.sh [--purge]` |

The installers include everything (no Python needed), start AttackGuard as a background service,
and serve the dashboard on http://127.0.0.1:8088. Settings: `C:\ProgramData\AttackGuard\attackguard.json`,
`/Library/Application Support/AttackGuard/attackguard.json` (macOS) or `/etc/attackguard/attackguard.json` (Linux).
After changing settings, restart the service (Windows: Services > AttackGuard; Linux: `sudo systemctl restart attackguard`;
macOS: `sudo launchctl kickstart -k system/com.attackguard.agent`).

Uninstalling removes the program, the service and every firewall block AttackGuard added.

## Commands

```bash
attackguard audit         # check this machine for weak security settings
attackguard scan          # look at existing logs once
attackguard baseline      # re-record important files after planned changes
attackguard unblock 1.2.3.4   # or --all: remove blocks AttackGuard added
attackguard demo --out demo && attackguard dashboard --db demo/demo.db --open   # try sample attacks
```

## Building the installers

See `packaging/RELEASE-CHECKLIST.md`. Short version: push the code to GitHub and run the `release`
workflow; it builds and install-tests every installer on Windows, macOS (Apple Silicon + Intel) and Linux.
Locally: `pyinstaller packaging/attackguard.spec`, then `packaging/linux/build-linux.sh`,
`packaging/macos/build-pkg.sh` (on a Mac) or `packaging\windows\build-windows.ps1` (on Windows).

## Running from source (developers)

```bash
python -m attackguard init && python -m attackguard watch
```

## Configuration (`attackguard.json`)

* `sources` - which logs to read (`linux_auth`, `firewall`, `web_access`, `windows_eventlog`, `windows_csv`, `macos_unified`).
* `allowlist` - networks that are never alerted on or blocked.
* `threat_ip_file` - a text file with one bad IP per line (e.g. exported from your firewall vendor or AbuseIPDB).
* `detection` - thresholds (failed logins, time windows, port counts, work hours for off-hours login alerts).
* `alerts.email` / `alerts.webhook` - put secrets in environment variables (`ATTACKGUARD_SMTP_PASSWORD`, `ATTACKGUARD_WEBHOOK_URL`), not in the file.
* `response` - `off` / `suggest` / `auto`, minimum severity to block, firewall backend.
* `file_integrity.paths` - files and folders to watch for tampering.

## Safety notes

* AttackGuard only reads logs on the machine it runs on and changes nothing unless `response.mode` is `auto`.
* The dashboard listens on `127.0.0.1` only. Do not expose it to the internet.
* This is a first version (v0.1). It complements, not replaces, antivirus/EDR, patching, MFA and backups.

## Tests

```bash
python -m unittest discover -s tests -v
```
