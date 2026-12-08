# AttackGuard 0.2.0 test report

**Date:** 7 December 2026, updated 8 December 2026 · **Tested by:** Claude (AI engineer) · **Build:** 0.2.0 (standalone PyInstaller app; commit c4e3d48; central console from branch claude/project-thread-d6fxnc)

## 1. Summary

| Area | Result |
|---|---|
| Automated unit tests (43) on Python 3.9 and 3.13 | **Pass** (43/43; the pipeline run in section 4.8 had 26, before defect 12 and the central console) |
| Static analysis (pyflakes) | **Pass** (no findings) |
| Attack detection on sample logs from all 3 OSes (demo) | **Pass**: 137 events, 32 alerts, all expected attack types found |
| Live attack on an installed Linux server with automatic blocking | **Pass**: attackers blocked in iptables and unblocked again |
| Linux installers (.deb, .rpm, .tar.gz): install, upgrade, remove, purge | **Pass** |
| Uninstall removes firewall blocks and all files | **Pass** |
| Dashboard access control (key required, key file mode 600) | **Pass** (401 without key, 200 with key) |
| ASD Essential Eight check: Linux (real machine), Windows and macOS (recorded settings) | **Pass** |
| Hardening fixes and undo (Linux sysctl, SSH, auditd rules) | **Pass**: settings applied and fully restored |
| Windows setup.exe: build, ASD check, install, service running, uninstall (Windows Server 2025) | **Pass** in the GitHub Actions pipeline (section 4.8) |
| macOS .pkg: build, install, ASD check, uninstall (macOS 15, Apple Silicon and Intel) | **Pass** in the GitHub Actions pipeline (section 4.8) |
| Linux .deb with systemd service and dashboard login; .rpm on Rocky Linux 8 | **Pass** in the GitHub Actions pipeline (section 4.8) |
| Central console: enrolment over mutual TLS, alerts from 3 machines, block everywhere (section 4.9) | **Pass** |
| Attacker inside the network: escalated alerts, LAN blocking, automatic isolation, protected list with MFA | **Pass** |
| Isolate and release a compromised machine (Linux, real firewall) | **Pass** |
| Console security checks (13) and speed (179 check-ins a second) | **Pass** |
| Standard and Pro agents on one machine shown as one machine (section 4.9, C16) | **Pass** (with a stand-in Pro client; the Rust Pro agent was tested against the console separately) |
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

43 unit tests cover log parsing for every supported format, detection rules and thresholds, the allowlist,
the rule that private addresses are never blocked, firewall commands for all 5 firewall types, file-integrity
detection, Windows/macOS/Linux ASD evaluation (including Windows end-of-life by edition), maturity-level
calculation, report rendering, the fix/undo journal, dashboard login and reading saved settings files (UTF-8 and UTF-16).
16 of them cover the central console: authenticator codes (RFC 6238 test vectors), password rules, threat-feed
parsing, CEF output, inside-network alert escalation, first-remote-login alerts and the learning period, isolation
firewall rules, refusing to isolate without a known console address, shared blocks, and two end-to-end tests that
start a real console and agents over mutual TLS (enrolment, alerts, correlation, LAN blocks, isolation,
allowlist alerts, automatic isolation, revocation, sign-in with MFA, CSRF, protected-list step-up), and linking a Pro agent to the Standard agent on the same machine.

![Unit tests with the console, 43 of 43](images/58-console-unit-tests.png)

Output: [10-unit-tests.txt](evidence/console-2026-12-08/10-unit-tests.txt).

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

### 4.9 Central console (AttackGuard Console)

**Set-up:** the standalone app (38 MB, built with PyInstaller from this branch) on an Ubuntu 24.04 test host. One
console and three enrolled machines:

* **web-server-01**, on the console host, with the 32 sample attacks from 4.1 in its history;
* **FILESERVER**, on the console host;
* **RECEPTION-PC**, in its own Linux network namespace with its own firewall and address (10.99.0.2), connected to
  the host (10.99.0.1) by a virtual network cable. This stands in for a separate PC on the office LAN.

The script that ran every step is [run-evidence.sh](evidence/console-2026-12-08/run-evidence.sh), and the full
outputs are in [docs/evidence/console-2026-12-08/](evidence/console-2026-12-08/). Secrets are replaced with
`<token>`, `<code>` or `XXXX` in the outputs.

| # | Test | Expected | Result |
|---|---|---|---|
| C1 | `console init`, `add-user` (password + authenticator key), `token --uses 4`, `serve`; health check over TLS | Console answers | **Pass** |
| C2 | Enrol 3 machines with one token (`agent enroll ... --name`) | All 3 listed with OS, version and address; agent key file mode 600 | **Pass** |
| C3 | Alert upload | 156 alerts reach the console (30 critical); a second check-in sends 0 (no duplicates) | **Pass** |
| C4 | Block an internet attacker everywhere, then unblock | iptables DROP rule added at the next check-in, removed after unblock | **Pass** |
| C5 | Try to block loopback, the console, and the admin's own PC | All refused | **Pass** |
| C6 | Isolate RECEPTION-PC from the console | PC cannot reach the file server; network cannot reach the PC's port 3389; PC still checks in; console shows "isolated since ..." | **Pass** |
| C7 | Release from isolation | Isolation rules removed; PC reaches the file server again (HTTP 200) | **Pass** |
| C8 | RECEPTION-PC (runs AttackGuard) guesses SSH passwords on web-server-01, gets in, then port-scans FILESERVER | "Inside your network" alerts: brute force and break-in **critical**, port scan **high**; "Device 10.99.0.2 inside your network is attacking 2 of your machines" **critical**; PC blocked automatically **and isolated automatically**; the console host keeps the PC's console link open | **Pass** |
| C9 | A device without AttackGuard (10.99.0.3, e.g. a printer) attacks web-server-01 | 3 inside-network alerts; every machine, including RECEPTION-PC, blocks 10.99.0.3 | **Pass** |
| C10 | Change the console's protected list without, then with, a new authenticator code | Without: refused (`need_code`). With: saved, audited, **high** alert "Protected list changed by gagan" | **Pass** |
| C11 | Edit the allowlist in FILESERVER's settings file (attacker adds own range) | **High** alert "Allowlist changed on FILESERVER" listing the added range | **Pass** |
| C12 | 13 security checks (table below) | All refused or protected as designed | **Pass** |
| C13 | SIEM: syslog receiver on UDP, "Save & send test", then a new critical alert | Test message and the alert arrive as CEF | **Pass** |
| C14 | Speed: 200 check-ins from 10 parallel clients | 179 check-ins/s; median 51 ms, p95 78 ms; console uses 43 MB memory | **Pass** |
| C15 | Web console in Chrome: every page, as admin | No page errors; screenshots below | **Pass** |
| C16 | Standard + Pro on one machine: a Pro agent (stand-in client using the same protocol as the Rust Pro agent) enrols on web-server-01 with `edition: pro` and the Standard agent's id; a Pro agent on RECEPTION-PC claims web-server-01's id | First is linked and shown as "Standard + Pro"; the false claim from another address is **not** linked; after a correct install both machines show "Standard + Pro" and the console counts 3 machines, not 5 agents | **Pass** |

Security checks (C12, output in `7-security.txt`):

| Check | Result |
|---|---|
| Agent API without a client certificate | HTTP 401 |
| Token for 4 machines used by a 5th machine | Refused: "token is invalid, used up or expired" |
| Token whose fingerprint does not match the console (impostor console) | Refused: "possible interception. Not enrolled." |
| TLS 1.1 | Refused; TLS 1.3 used (TLS_AES_256_GCM_SHA384) |
| Web API without signing in | HTTP 401 |
| Right password, wrong authenticator code | HTTP 403 |
| Signed in but no CSRF token | HTTP 403 |
| Request from another web site (Origin check) | HTTP 403 |
| Security headers | CSP without inline script, HSTS, X-Frame-Options DENY, no-referrer; cookie `__Host-`, Secure, HttpOnly, SameSite=Strict |
| Same authenticator code used twice | Refused |
| 5 wrong attempts | Account locked, even with the right password and code; `console unlock` frees it |
| Private key files | Mode 600 (CA, server and agent keys) |
| Revoked machine | Check-in refused: "401: unknown, revoked or replaced agent certificate" |

![Set-up and enrolment](images/51-console-setup-enrol.png)

![Block everywhere](images/52-console-blocking.png)

![Isolation and release](images/53-console-isolation.png)

![Attacker inside the network](images/54-console-lateral.png)

![Protected list and allowlist alerts](images/55-console-protected-list.png)

![Security checks](images/56-console-security.png)

![SIEM and speed](images/57-console-siem-speed.png)

![Standard and Pro editions (C16)](images/63-console-editions.png)

Web console screenshots (Chrome, 1440 × 900), taken after the steps above:

![Sign-in](images/40-console-login.png)

![Wrong code refused](images/41-console-login-wrong-code.png)

![Overview](images/42-console-overview.png)

![Machines](images/43-console-machines.png)

![RECEPTION-PC isolated](images/44-console-machine-isolated.png)

![Inside-network alerts](images/45-console-alerts-lateral.png)

![Blocking: LAN and protected list](images/46-console-blocking-lan.png)

![Add machines](images/47-console-add-machines.png)

![Alert channels and feeds](images/48-console-integrations.png)

![Users](images/49-console-users.png)

![Audit log](images/50-console-audit.png)

![C16: Edition column](images/60-console-machines-editions.png)

![C16: machine with Standard and Pro](images/61-console-machine-standard-pro.png)

![C16: the Pro agent's own page](images/62-console-machine-pro-agent.png)

The Essential Eight figures on the overview come from a real `harden` run on the Linux test host, sent by all
three machines. Isolation on Windows (Windows Firewall) and macOS (pf) is covered by unit tests of the rules and
still needs a test on real machines (section 7).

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
| 13 | Console (test C4): a console block was skipped as "already blocked" on a machine that had only *suggested* a block for that address, so the attacker was not blocked | A suggested-only block is now applied when the console asks; regression test added |
| 14 | Console (test C8): when the console host blocked a compromised PC that runs AttackGuard, the PC also lost its link to the console, so it could no longer be isolated or released | An attacking machine that runs AttackGuard is isolated automatically; the console host skips blocking enrolled machines (they are isolated instead); regression test added |
| 15 | Console (test C8): the check for "never block my own address" missed addresses on extra network interfaces | Each machine now tests whether an address is its own before blocking it |
| 16 | Console: the new pipeline install test used a password containing the user name, which the password rule refuses (found when running the test locally) | User-name rule applies to names of 4+ characters; pipeline user renamed |
| 17 | Console evidence run: the first capture of security checks 7.2, 7.3 and 7.13 reused machine folders from an earlier run, so they showed "already enrolled" instead of the real check | Test script now starts from empty folders and revokes through the web API; re-run, all pass (this was a test-script fault, not a product fault) |

![Defects found by the pipeline, before the fixes](images/24-ci-defects-before.png)

## 7. Not yet tested (needed before release)

| Item | How |
|---|---|
| Windows 10 and 11 desktops, Server 2016–2022: install, Event Log reading, ASD check | Manual test (Server 2025 passed in the pipeline) |
| macOS 14 Sonoma and macOS 26; unified log reading and pf blocking on a real Mac | Manual test (macOS 15 install, ASD check and uninstall passed in the pipeline) |
| Windows fixes (registry, ASR, auditpol) on a real PC | Manual: apply `--fix safe`, run `harden`, then `--undo`, on a test PC |
| Console isolation on real Windows (Windows Firewall) and macOS (pf) machines | Manual: enrol a test PC and a test Mac, isolate, check that only the console is reachable, release |
| Console over the internet or VPN, and with 100+ machines | Pilot with a customer site |
| Console service install on Windows (WinSW) and Linux (systemd) from the installers | Runs in the pipeline after the merge to main |
| Load test (very large logs) | Planned |
| Independent penetration test of the dashboard and installers | Recommended before sale |
