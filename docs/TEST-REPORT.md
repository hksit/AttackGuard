# AttackGuard 0.2.0 test report

**Date:** 7 December 2026 · **Tested by:** Claude (AI engineer) · **Build:** 0.2.0 (standalone PyInstaller app, Python 3.13)

## 1. Summary

| Area | Result |
|---|---|
| Automated unit tests (26) on Python 3.9 and 3.13 | **Pass** (26/26 on both) |
| Static analysis (pyflakes) | **Pass** (no findings) |
| Attack detection on sample logs from all 3 OSes (demo) | **Pass**: 137 events, 32 alerts, all expected attack types found |
| Live attack on an installed Linux server with automatic blocking | **Pass**: attackers blocked in iptables and unblocked again |
| Linux installers (.deb, .rpm, .tar.gz): install, upgrade, remove, purge | **Pass** |
| Uninstall removes firewall blocks and all files | **Pass** |
| Dashboard access control (key required, key file mode 600) | **Pass** (401 without key, 200 with key) |
| ASD Essential Eight check: Linux (real machine), Windows and macOS (recorded settings) | **Pass** |
| Hardening fixes and undo (Linux sysctl, SSH, auditd rules) | **Pass**: settings applied and fully restored |
| Windows setup.exe and macOS .pkg on real machines | **Not run here.** Built and install-tested by the GitHub Actions pipeline once pushes are enabled; also needs manual testing (section 7). |

Defects found during testing were fixed before this report (section 6).

## 2. Test environment

| Item | Value |
|---|---|
| Test machine | Ubuntu 24.04.5 LTS (x86_64) container, root |
| Python versions | 3.13.18 (main), 3.9 (compatibility, oldest supported) |
| Browser for screenshots | Google Chrome (headless, Playwright) |
| Limitation | The container has no systemd, so the service was started by hand (`attackguard watch`). The auditd daemon could not start in the container; its rules were installed and checked. |

## 3. Automated tests

26 unit tests cover log parsing for every supported format, detection rules and thresholds, the allowlist,
the rule that private addresses are never blocked, firewall commands for all 5 firewall types, file-integrity
detection, Windows/macOS/Linux ASD evaluation (including Windows end-of-life by edition), maturity-level
calculation, report rendering, the fix/undo journal and dashboard login.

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

## 7. Not yet tested (needed before release)

| Item | How |
|---|---|
| Windows setup.exe install/uninstall, Windows service, Event Log reading, ASD check on a real PC | GitHub Actions `windows` job (automatic) + manual test on Windows 10, 11 and Server 2019/2022/2025 |
| macOS .pkg install, LaunchDaemon, unified log reading, pf blocking | GitHub Actions `macos` jobs + manual test on an Apple Silicon and an Intel Mac |
| systemd service start on a real Linux host | GitHub Actions `linux-deb-test` job (starts the service and calls the dashboard) |
| Windows fixes (registry, ASR, auditpol) on a real PC | Manual: apply `--fix safe`, run `harden`, then `--undo`, on a test PC |
| Load test (very large logs) | Planned |
| Independent penetration test of the dashboard and installers | Recommended before sale |
