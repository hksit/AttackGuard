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
| Load test (very large logs) | Planned |
| Independent penetration test of the dashboard and installers | Recommended before sale |

---

## 8. AttackGuard Pro agent 0.3.0 (paid edition, Rust)

**Date:** 8 December 2026 · **Build:** `agent-rs/` on branch `claude/project-thread-5wo6hr` · Guide: [PRO-AGENT.md](PRO-AGENT.md)
· Raw logs: `docs/evidence/pro-agent-2026-12-08/`

### 8.1 Summary

| Area | Result |
|---|---|
| Unit tests (18): entropy, encryption and tamper detection of the journal, licence signature / expiry / grace / forgery, ransomware rules (mass encryption, extension renames, decoys, allowlisted backup tool, normal editing not flagged), backup-wipe commands, tamper rule, isolation rules, process-tree kill, token parsing, password and signed-manifest checks | **Pass** on Linux, Windows, macOS (CI) |
| Free tier (no licence): ransomware simulation detected and alerted, **not** killed | **Pass** (Linux, Windows, macOS) |
| Pro licence: ransomware simulation stopped (fake encryptor killed) | **Pass** on all 5 builds. Dummy files encrypted before the kill, out of 60: Linux 6 to 10 (fanotify), Windows 12 to 14 (ETW), macOS 21 to 32 (fs_usage fallback, no Apple entitlement yet) |
| Pro: backup-wipe command (`vssadmin delete shadows`) killed | **Pass** Linux, Windows, macOS |
| Pro: write to a decoy file killed; write to the agent's settings killed | **Pass** Linux, Windows, macOS |
| Windows service: installed as LocalSystem, running; an administrator's `sc stop` is refused; uninstall removes it | **Pass** |
| Alerts stored encrypted (no plain text in the file), hash chain verifies; a deleted line is detected | **Pass** |
| File lock: locked licence file cannot be changed, even by root / an administrator; wrong password refused | **Pass** Linux, Windows, macOS |
| Machine isolation: only the console address and port reachable, release restores the network | **Pass** Linux (nftables, separate network namespace), Windows (Windows Firewall, 5-second test). macOS pf isolation not yet run (would cut the build machine off) |
| Real AttackGuard Console (PR 1, commit f52a3c5): mTLS enrolment, forged CA fingerprint refused, alert ingested, console-driven isolate and release | **Pass** (Linux) |
| Only one agent may run per data folder | **Pass** (a second copy refuses to start) |

### 8.2 Live tests on Linux (Ubuntu 24.04, kernel 6.18, root)

`tests/live/unix.sh`: free tier, then a Pro licence issued with the development key, then the simulation,
backup-wipe, decoy and tamper tests, the encrypted journal and the file lock. Every check passed.

![Free tier detects but does not stop](images/31-pro-free-tier.png)
![Pro stops the ransomware simulation](images/30-pro-ransomware-stopped.png)
![Backup wipe, decoy, tamper; journal; lock](images/34-pro-tamper.png)

### 8.3 Isolation and the console

`tests/live/isolation-netns.sh` runs the agent in its own network namespace with a fake console on
10.77.0.1:8443 and another web server on :9000. Isolated: console 200, other 000 (blocked); released: both 200.

`tests/live/console-e2e.sh` runs the real Python console from PR 1 and the Rust agent: enrolment over mTLS,
a token with a wrong CA fingerprint is refused ("possible interception. Not enrolled."), the ransomware alert
arrives in the console database as `pro_ransomware`/critical, the console's isolate request is applied within
one check-in and reported back as "isolated since ...", and release restores access.

![Isolation](images/32-pro-isolation.png)
![Pro agent with the AttackGuard Console](images/33-pro-console-e2e.png)

### 8.4 Windows and macOS (GitHub Actions)

Final pipeline run in section 8.5. Notes:

- **Windows (ETW)**: the Kernel-Process, Kernel-File and Kernel-Network ETW providers start without a driver;
  the simulation was stopped after 13 to 14 files, and the backup-wipe and decoy writer were killed (exit code
  `0xC0DEDEAD`, set by the agent).
- **macOS without Apple's Endpoint Security entitlement** (the CI runners and any unsigned build): the agent
  falls back to polling plus `fs_usage` tracing (built into macOS) to find the exact process, and that passed
  every test, but it is slower: 21 to 32 of 60 dummy files were encrypted before the kill, against 6 to 14 on
  Linux and Windows. If it cannot be sure which process wrote the files, it **alerts but does not kill**. This rule was added after the first macOS run, where
  guessing by "biggest disk writer" blamed Spotlight (`mds_stores`) and killed it (defect P1 below).

### 8.5 Pipeline result

GitHub Actions run [48068335717](https://github.com/hksit/AttackGuard/actions/runs/48068335717) on commit
f705170: **all 5 jobs passed** (Windows Server x86_64, macOS 15 Apple Silicon and Intel, Linux x86_64 and
arm64 static builds). Each job ran the 18 unit tests, the hardened release build, the live protection test,
and install/uninstall as a service; Linux also ran the isolation test. Signing steps report "NOT signed"
because no certificates are configured yet. Full logs: `docs/evidence/pro-agent-2026-12-08/ci-run-48068335717/`.

A second run on the same commit, and later runs, still failed now and then (defects P10 to P13: timing
races in the macOS and Windows file sensors, and a crash when output was cut short). After those fixes, both
runs on commit 2e35493 passed all 5 jobs: run
[48073668528](https://github.com/hksit/AttackGuard/actions/runs/48073668528) (logs in
`docs/evidence/pro-agent-2026-12-08/ci-run-48073668528/`, 13 to 16 checks passed per job and none failed)
and run [48073656712](https://github.com/hksit/AttackGuard/actions/runs/48073656712). Dummy files encrypted
before the kill in run 48073668528: Linux 6 and 8, Windows 14, macOS 28 and 29.

![All operating systems](images/35-pro-ci-all-os.png)

Six earlier runs failed while the Windows and macOS sensors were being fixed; those failures are defects P1 and
P3 to P6 below.

### 8.6 Defects found and fixed while testing the Pro agent

| # | Defect | Fix |
|---|---|---|
| P1 | **macOS polling sensor killed the wrong process** (Spotlight `mds_stores`) because it guessed the writer from disk activity | A guessed process is never killed (alert only); macOS processes under `/System/`, `/usr/libexec/`, `/sbin/` are never killed; `fs_usage` used for exact attribution |
| P2 | Two agents started on the same data folder forked the alert journal's hash chain (`verify-journal` reported it, correctly) | Single-instance lock |
| P3 | Windows: locking files with "deny write" also denied reading them (generic rights include SYNCHRONIZE), so every command failed with "Access is denied" after `protect lock` | Lock by giving ownership to SYSTEM and read-only access to Administrators; unlock takes ownership back after the password |
| P4 | Windows: overwriting a file (Set-Content) was not seen as a write, because the cached write is issued later by the system | Create events with overwrite/supersede disposition count as writes |
| P5 | Windows: extra debug output written into the agent's own log folder fed back into the file sensor and stalled it | Debug output removed from the file sensor |
| P6 | macOS paths reported as `/private/tmp/...` did not match folder settings written as `/tmp/...` | Folder settings are resolved to their real path at start |
| P8 | Windows: a file change was sometimes blamed on the cache manager (System) or a scanner, which cannot be killed | The first user-mode writer owns the change |
| P9 | macOS: after an agent restart the `fs_usage` tracer could not start because the old one was still running (only one trace at a time) | The tracer is stopped on exit and restarted until it runs |
| P10 | macOS (found in a second pipeline run on the same commit, run 48068327207): the decoy-file test failed once. The `fs_usage` output arrived after the folder scan, so the change was reported as "unknown process", and that process was still in its quiet period from the previous test, so no alert was raised. Log: [macos-arm64-FAILED.log](evidence/pro-agent-2026-12-08/ci-run-48068327207/macos-arm64-FAILED.log) | The scanner now waits up to 3 seconds for the tracer to name the writer before reporting "unknown", and a decoy change always alerts, even during a quiet period (new unit test `decoy_alerts_even_while_unknown_writer_is_quiet`). Re-tested in the pipeline, see 8.5 |
| P11 | Windows (run 48069643566, a commit that changed only documents): the decoy-file test failed once. The agent reported a write only when Windows sent the file's final Close event, and for a cached file that can come many seconds after the program closed it. Log: [windows-x86_64-FAILED.log](evidence/pro-agent-2026-12-08/ci-run-48069643566/windows-x86_64-FAILED.log) | Writes are now reported at Cleanup, the moment the writing program closes its handle, with Close kept as a backstop. Re-tested in the pipeline, see 8.5 |
| P12 | macOS (run 48070729093): the settings-tamper test failed once with no alert. `fs_usage` names threads, not processes, so the agent's own writes in its data folder (status file) were not recognised as its own; when the tracer had not yet shown the tester's write, the folder-level guess picked the agent itself, which it never kills. Log: [macos-x86_64-FAILED.log](evidence/pro-agent-2026-12-08/ci-run-48070729093/macos-x86_64-FAILED.log) | The agent's own threads are now ignored by the tracer and can never be returned as the writer. Re-tested in the pipeline, see 8.5 |
| P13 | macOS (run 48072542465, install/uninstall step; all live tests passed): `attackguard-pro status | head -20` crashed with "failed printing to stdout: Broken pipe" when the status grew past 20 lines. Log: [macos-x86_64-FAILED.log](evidence/pro-agent-2026-12-08/ci-run-48072542465/macos-x86_64-FAILED.log) | The tool now stops quietly when its output pipe closes, like other command-line tools; the pipeline step no longer cuts the output |
| P7 | The test's backup-wipe command line was also in the test runner's own shell, which the agent correctly killed | Test scripts moved to files |

### 8.7 Not yet tested (Pro)

| Item | How |
|---|---|
| macOS with the Endpoint Security entitlement | Needs Apple to grant the entitlement and a signed build |
| Windows 10/11 desktops with real user activity (false positives from OneDrive, backup tools, compilers) | Pilot on staff PCs for 2 weeks with `ransomware.kill` off, review alerts, then turn on |
| Real ransomware samples | In an isolated lab only, by a security tester |
| Signed releases (Authenticode, Developer ID, release manifest) | Needs the certificates (see PRO-AGENT.md) |
| Performance on busy file servers | Planned |
