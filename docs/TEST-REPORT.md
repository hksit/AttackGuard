# AttackGuard 0.2.0 test report

**Date:** 7 December 2026, updated 8 December 2026 · **Tested by:** Claude (AI engineer) · **Build:** 0.2.0 (standalone PyInstaller app; commit c4e3d48)

## 1. Summary

| Area | Result |
|---|---|
| Automated unit tests (27) on Python 3.9 and 3.13 | **Pass** (27/27; the pipeline run in section 4.8 had 26, the 27th was added with defect 12) |
| Static analysis (pyflakes) | **Pass** (no findings) |
| Attack detection on sample logs from all 3 OSes (demo) | **Pass**: 137 events, 32 alerts, all expected attack types found |
| Live attack on an installed Linux server with automatic blocking | **Pass**: attackers blocked in iptables and unblocked again |
| Linux installers (.deb, .rpm, .tar.gz): install, upgrade, remove, purge | **Pass** |
| Bot defence: password bot, flood, exploit bot and 10-address botnet attacking together (Linux, live) | **Pass**: all blocked, real visitor and user not affected (section 4.2.1) |
| Uninstall removes firewall blocks and all files | **Pass** |
| Dashboard access control (key required, key file mode 600) | **Pass** (401 without key, 200 with key) |
| ASD Essential Eight check: Linux (real machine), Windows and macOS (recorded settings) | **Pass** |
| Hardening fixes and undo (Linux sysctl, SSH, auditd rules) | **Pass**: settings applied and fully restored |
| Windows setup.exe: build, ASD check, install, service running, uninstall (Windows Server 2025) | **Pass** in the GitHub Actions pipeline (section 4.8) |
| macOS .pkg: build, install, ASD check, uninstall (macOS 15, Apple Silicon and Intel) | **Pass** in the GitHub Actions pipeline (section 4.8) |
| Linux .deb with systemd service and dashboard login; .rpm on Rocky Linux 8 | **Pass** in the GitHub Actions pipeline (section 4.8) |
| Windows 10/11 desktops and real Macs used by staff | **Not run yet.** Needs manual testing (section 7). |

Defects found during testing were fixed before this report (section 6).

## 2. Test environment

| Item | Value |
|---|---|
| Test machine | Ubuntu 24.04.5 LTS (x86_64) container, root |
| Python versions | 3.13.18 (main), 3.9 (compatibility, oldest supported) |
| Browser for screenshots | Google Chrome (headless, Playwright) |
| Limitation | The container has no systemd, so the service was started by hand (`attackguard watch`). The auditd daemon could not start in the container; its rules were installed and checked. |

## 3. Automated tests

27 unit tests cover log parsing for every supported format, detection rules and thresholds, the allowlist,
the rule that private addresses are never blocked, firewall commands for all 5 firewall types, file-integrity
detection, Windows/macOS/Linux ASD evaluation (including Windows end-of-life by edition), maturity-level
calculation, report rendering, the fix/undo journal, dashboard login and reading saved settings files (UTF-8 and UTF-16).

![Unit tests](images/14-terminal-tests.png)

## 4. Functional tests

### 4.1 Attack detection (demo with sample attacks)
Sample logs contain real attack patterns for Linux SSH, a ufw firewall, nginx, Windows Security events,
Windows Firewall and the macOS unified log. Every expected attack was detected:

| Attack in sample | Alert raised | Severity |
|---|---|---|
| 8 SSH password guesses, then success (185.220.101.45) | Brute-force + **Successful login after 8 failures** | High, **Critical** |
| 7 RDP guesses as Administrator, then success | Brute-force RDP + **Successful login after 7 failures** | High, **Critical** |
| 7 different usernames from one IP | Password spraying | High |
| 20-port and 12-port scans (Linux ufw, Windows Firewall), 11-port scan (macOS firewall) | Port scan ×3 | Medium |
| New user + added to Administrators/sudo | Account change ×4 | High |
| Windows Security log cleared (event 1102) | Security audit log was CLEARED | **Critical** |
| `sudo bash -c "curl … \| bash"` | Risky admin command | High |
| SQL injection, XSS, path traversal, command injection, Log4Shell, sqlmap | 6 web-attack alerts + "Sustained web attack" | High/**Critical** |
| `.env` / `.git` / wp-config probes, 35 × 404 with gobuster | Sensitive file probe, scanner, enumeration | Medium/High |
| Request to `/uploads/shell.php?cmd=whoami` | Web shell access | **Critical** |
| New `shell.php` dropped in the web root | File integrity: new file (possible web shell) | High |
| IP on the threat list | Known-bad IP | High |
| Normal traffic from 10.0.0.x, machine accounts (`WIN-PC01$`) | No alert (correct) | – |

![Demo](images/10-terminal-demo.png)
![Dashboard after demo](images/01-dashboard.png)

### 4.2 Live attack with automatic blocking
The .deb package was installed, `response.mode` was set to `auto`, and attack lines were written into the
real system logs (`/var/log/secure`, `/var/log/nginx/access.log`).

Result: the SSH brute-force and the SQL injection were detected within one scan. Both attacker IPs were added
to iptables, and `attackguard unblock --all` removed them again.

![Live attack](images/11-terminal-live-attack.png)

### 4.2.1 Bot defence, live test (1 January 2027)

Real nginx, OpenSSH and iptables on Ubuntu 24.04 in an isolated lab network without internet access. Simulated bots made
real connections. The service ran with `attackguard bots auto`. Script: [run-evidence.sh](evidence/bots-2027-01-01/run-evidence.sh);
raw output: [docs/evidence/bots-2027-01-01/](evidence/bots-2027-01-01/).

| # | Test | Result |
|---|---|---|
| B1 | Default mode: password bot, 40 tries | **Pass**: reported and suggested, nothing blocked |
| B2 | Password bot on the website login (185.220.101.45) | **Pass**: blocked after 21 tries, 5.3 s |
| B3 | Request flood (45.155.205.33) | **Pass**: blocked after 4.9 s. 10,237 requests were answered before that. |
| B4 | Exploit bot looking for `.env`, `.git`, phpunit... (80.94.95.10) | **Pass**: blocked after 7 requests, 6.0 s |
| B5 | Botnet: 10 addresses, 2 SSH guesses each on account `anna` | **Pass**: all 10 banned; the normal limit (5 per address) would have missed it |
| B6 | Before and after B2 to B5: a real visitor, and `anna` logging in from her own address | **Pass**: both worked each time |
| B7 | Ban ends by itself (first ban set to 1 minute for the test) | **Pass**: firewall rules removed, page reachable again |
| B8 | The same bot comes back | **Pass**: second offence, banned for 1 day |
| B9 | `attackguard unblock --all` | **Pass**: no firewall rules left |
| B10 | 24 unit tests: limits, allowlist, shared addresses, old logs, fake and real crawlers, ban limit, firewall failure | **Pass** (24/24) |

![Live bot attack](images/70-bots-live-attack.png)
![Service log](images/73-bots-service-log.png)
![Ban ends and repeat offender](images/72-bots-ban-ends.png)
![Dashboard](images/71-bots-dashboard.png)
![Unit tests](images/74-bots-unit-tests.png)

Not tested live: the fake-crawler check against real DNS (the lab has none; tested with simulated DNS answers), the site-wide
flood alert and trap page (unit tests only), and bans on Windows Firewall, ufw, firewalld and macOS pf (the ban uses the same
commands as the existing blocking).

### 4.3 Install, upgrade, uninstall (Linux)

| Test | .deb | .rpm | .tar.gz |
|---|---|---|---|
| Install: files, `attackguard` command, settings created (mode 600), first ASD check run | Pass | Pass | Pass |
| Upgrade / reinstall keeps the customer's settings | Pass | – | Pass |
| Remove keeps settings, removes program | Pass | Pass | Pass |
| Purge deletes settings and history | Pass | n/a | Pass (`--purge`) |
| Uninstall removes firewall blocks AttackGuard added | Pass (iptables rule removed) | Pass (unblock run) | Pass |

![Install](images/12-terminal-install.png)
![Uninstall](images/13-terminal-uninstall.png)

### 4.4 Dashboard security

| Test | Result |
|---|---|
| Request without key | 401 locked page |
| Request with admin key | 200 |
| Key file permissions | `-rw------- root` |
| Attacker-controlled text in alerts (log lines) shown as text, never run as HTML | Pass (built with `textContent`; Content-Security-Policy set) |
| Changes (Resolve) need a custom header and the session cookie (CSRF protection) | Pass (403 without) |
| Listens on 127.0.0.1 only | Pass |

![Locked](images/04-dashboard-locked.png)

### 4.5 ASD Essential Eight check

| Platform | How tested | Result |
|---|---|---|
| Linux | Real check of the test machine | Report produced; found 77 pending security updates, no application control, no execve logging, no central logging, NOPASSWD sudo |
| Windows 11 Pro office PC | Recorded settings (`samples/hardening/windows11_pro_office_pc.json`) | Correctly flags Windows 11 24H2 Home/Pro end of support (13 Oct 2026), 53-day-old patches, no macro policy, no ASR rules, no LAPS, weak password policy, stale account |
| macOS 15 | Recorded settings | Correctly flags firewall off, pending update, no Time Machine, extra admin |

![Windows report](images/05-report-windows.png)
![Linux check](images/17-terminal-harden-linux.png)
![macOS report](images/08-report-macos.png)

### 4.6 Hardening fixes and undo (Linux)

| Fix | Applied | Verified with | Undo |
|---|---|---|---|
| LNX-SYSCTL | /etc/sysctl.d/60-attackguard-asd.conf | `sysctl -p` accepted all 15 values | File removed, old runtime values restored |
| LNX-SSH | /etc/ssh/sshd_config.d/60-attackguard-asd.conf | `sshd -T`: permitrootlogin no, maxauthtries 4, x11forwarding no, logingracetime 60 | File removed, sshd reloaded |
| LNX-AUDIT | /etc/audit/rules.d/60-attackguard.rules (execve + identity rules) | ASD check then showed "execve rule: True" | File removed |

![Fix and undo](images/15-terminal-fix-undo.png)

### 4.7 Resource use
Standalone app: 20 MB on disk; about 26 MB memory while running as a service.

### 4.8 Windows, macOS and Linux build machines (GitHub Actions)

Every push to the code builds the installers on real Windows, macOS and Linux machines and tests them. The
results below come from run [48041721564](https://github.com/hksit/AttackGuard/actions/runs/48041721564)
(8 December 2026, commit c4e3d48). The screenshots are rendered from the job logs; the full logs are in
[docs/evidence/ci-2026-12-08/](evidence/ci-2026-12-08/).

| Machine | What was tested | Result |
|---|---|---|
| Windows Server 2025 Datacenter | Build setup.exe; attack demo; settings collector (12 s); `attackguard harden`; silent install; service **Running**; `--version` 0.2.0; silent uninstall; service removed | **Pass** |
| macOS 15.8 (Apple Silicon) and macOS 15.7 (Intel) | Build .pkg; attack demo; install; `attackguard harden`; uninstall removes firewall blocks and files | **Pass** |
| Rocky Linux 8 (x86_64) and Ubuntu 24.04 (arm64) | Unit tests; build .deb/.rpm/.tar.gz; attack demo; .rpm install and remove | **Pass** |
| Ubuntu 24.04 with systemd | .deb install; service **active**; dashboard answers **401** without its key and returns data with it; purge removes /opt/attackguard and /etc/attackguard | **Pass** |
| Ubuntu 24.04, Python 3.9 and 3.13 | 26 unit tests | **Pass** (26/26) |

![All pipeline jobs passed](images/18-ci-overview.png)

![Windows: settings collector, ASD check, install and uninstall](images/19-ci-windows.png)

![macOS Apple Silicon: install, ASD check, uninstall](images/20-ci-macos-15.png)

![macOS Intel: install, ASD check, uninstall](images/21-ci-macos-15-intel.png)

![Linux: rpm and deb install, service, dashboard login, removal](images/22-ci-linux.png)

![Unit tests on Python 3.9 and 3.13](images/23-ci-unit-tests.png)

## 5. Compatibility

| Item | Result |
|---|---|
| Python 3.9 (macOS system Python) and 3.13 | Pass |
| Linux packages built on Rocky Linux 8 (glibc 2.28) in the pipeline | Runs on RHEL 8+, Ubuntu 20.04+, Debian 10+ |
| Windows timestamps with 7 decimal places, macOS `+0000` offsets | Pass (tested) |

## 6. Defects found and fixed during testing

| # | Defect | Fix |
|---|---|---|
| 1 | Hardening sysctl file put comments after values; `sysctl` cannot parse that | Comments moved to their own lines; verified with `sysctl -p` |
| 2 | Maturity level could show ML3 when higher levels had only manual items | Levels now stop where nothing can be verified; marked with \* |
| 3 | macOS pf block command missed the anchor name | Fixed to `pfctl -a attackguard -t attackguard` |
| 4 | Windows LTSC editions ("EnterpriseS") were treated as Pro for end-of-life dates | Edition detection fixed; unit test added |
| 5 | Linux packages built on Ubuntu 24.04 would not run on older distros (glibc) | Pipeline builds on Rocky Linux 8 |
| 6 | Timestamps like `+0000` failed on Python 3.9/3.10 | Normalised before parsing; tested on 3.9 |
| 7 | Finished scan pointed to the old dashboard command | Now says `attackguard open` (the live-attack screenshot was taken before this fix) |
| 8 | Pipeline: Python 3.9 not available on the newest Ubuntu build machine (26.04) | Unit tests pinned to Ubuntu 24.04, which still has 3.9 |
| 9 | Pipeline: Linux install test called the dashboard without its access key, so it got "401" and failed | Test now checks 401 without the key **and** a correct answer with it, which also proves the login works |
| 10 | Pipeline: the macOS 14 build machine was no longer available and the job was cancelled | Apple Silicon build moved to macOS 15 |
| 11 | **Windows: `attackguard harden` never finished** on Windows Server. The timing trace showed it stuck in the backup check: `wbadmin get versions` can wait forever. This would also have hit customers. | wbadmin now runs with a 60-second limit and no keyboard input; shadow-copy query limited to 60 s; whole collector limited to 5 minutes with the process tree stopped; a slow collector now prints one clear message instead of a crash. Optional features read with one fast query instead of DISM. Result: collector finishes in 12 s. |

| 12 | Found while writing the manual: a settings file saved with `>` in Windows PowerShell 5.1 is UTF-16, which `harden --facts` could not read | Facts files are read as UTF-16 or UTF-8; unit test added (27 tests now) |

![Defects found by the pipeline, before the fixes](images/24-ci-defects-before.png)

## 7. Not yet tested (needed before release)

| Item | How |
|---|---|
| Windows 10 and 11 desktops, Server 2016–2022: install, Event Log reading, ASD check | Manual test (Server 2025 passed in the pipeline) |
| macOS 14 Sonoma and macOS 26; unified log reading and pf blocking on a real Mac | Manual test (macOS 15 install, ASD check and uninstall passed in the pipeline) |
| Windows fixes (registry, ASR, auditpol) on a real PC | Manual: apply `--fix safe`, run `harden`, then `--undo`, on a test PC |
| Bot defence on a real Windows PC and Mac, and the fake-crawler check with real DNS | Manual test |
| Load test (very large logs) | Planned |
| Independent penetration test of the dashboard and installers | Recommended before sale |
