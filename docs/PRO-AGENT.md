# AttackGuard Pro agent (paid edition)

Version 0.3.0 · Rust · Windows, Linux, macOS · source in [`agent-rs/`](../agent-rs)

AttackGuard Pro is the paid edition. It is a separate program from AttackGuard Standard (the Python app), and
the two are linked: they report to the same AttackGuard Console, which shows a machine running both as one row
with edition **Standard + Pro**, and a licence file unlocks the paid features. Customers start with Standard; when
they are happy, they add Pro to the machines that matter.

Pro is written in Rust (memory-safe, one self-contained binary, no runtime to install).

## What Pro adds

| Feature | How | Licence feature |
|---|---|---|
| Deep OS telemetry, no kernel driver | Linux: fanotify (file writes with an open handle, renames, deletes, each with the process id) + kernel process connector (exec/exit) + /proc/net (connections with owning process). Windows: ETW Kernel-Process, Kernel-File, Kernel-Network. macOS: Apple Endpoint Security. Portable polling fallback everywhere. | `deep_telemetry` |
| Ransomware detection | Per process, in a 20 s window: many files written that look encrypted (Shannon entropy of the first 64 KB >= 7.2 bits/byte, skipping file types that are compressed by nature), or many files renamed to one new extension, or any change to a decoy file the agent planted. | detection is free |
| Ransomware response | Suspends then kills the process and every process it started. Never kills OS-critical processes or itself. Optional automatic isolation (`ransomware.auto_isolate`). | `ransomware_kill` |
| Backup destruction blocking | Kills `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit ... recoveryenabled no`, `wbadmin delete catalog`, `tmutil delete/disable` and similar (MITRE T1490). | `ransomware_kill` |
| Machine isolation | Only loopback and TCP to the console's address and port stay open. Linux nftables (iptables fallback), Windows Defender Firewall block rules, macOS pf anchor. Survives reboot. From the console's Isolate button or `attackguard-pro isolate on`. | `isolation` |
| Encrypted, tamper-evident local data | Alerts are stored with XChaCha20-Poly1305; each record carries the SHA-256 of the previous one, so deleting or editing alerts is detected (`verify-journal`). The data key is wrapped with DPAPI on Windows and root-only elsewhere. | always |
| Console link | Same protocol and mTLS as Standard: enrolment token with CA fingerprint pinning, P-256 key generated on the machine, client certificate, TLS 1.2/1.3 (rustls). Works while isolated (cached console IP). | `console_link` |
| Tamper protection | Uninstall password (Argon2id); agent files locked (Linux immutable flag, macOS `schg`, Windows ACL deny for Administrators); any write to the agent's files kills the writer and raises a critical alert; signed release manifest checked at start; Windows service only stoppable by SYSTEM, restarts on failure; systemd `Restart=always`, launchd `KeepAlive`. | `tamper_protection` |
| Release hardening | LTO, `panic=abort`, symbols stripped, overflow checks on, static CRT + Control Flow Guard (Windows), full RELRO + non-exec stack (Linux), licence checks use compile-time string obfuscation. | build |

Without a licence Pro runs as **detection only**: it still detects and alerts locally, so a customer can try
it, but it kills nothing, isolates nothing and does not report to the console.

## Honest limits

- **Not an EDR replacement.** Pro does not have a kernel driver, cloud analytics, a threat-hunting team or
  years of malware research behind it. It is a strong, focused layer for SMBs. Do not claim parity with
  CrowdStrike, SentinelOne or Microsoft Defender for Endpoint.
- **Admin/root can defeat it.** Without a signed kernel driver (Windows ELAM/PPL) any user-mode agent can be
  stopped by a determined administrator. Tamper protection makes this slow, noisy and visible.
- **Some files are lost before the kill.** In tests 6 to 14 of 60 dummy files were encrypted before the
  process was stopped on Linux and Windows, and 21 to 32 on macOS without Apple's entitlement. Backups remain essential.
- **macOS needs Apple's approval.** Endpoint Security requires the `com.apple.developer.endpoint-security.client`
  entitlement, which Apple grants to the vendor's Developer ID team on request. Until then, macOS uses a
  fallback: polling for changed files plus `fs_usage` (built into macOS) to name the exact process. It works
  but is slower; if the process cannot be identified, the agent alerts without killing.
- **Windows needs a code-signing certificate** so SmartScreen and admins trust the binary. Only the business can buy one.
- **Linux eBPF**: the Linux sensor uses fanotify and the process connector (built into every kernel since
  5.1/2.6.15, no compile toolchain needed on the machine). They see the same file and process events the
  ransomware logic needs. An eBPF sensor (for richer network and syscall data) is a possible next step.
- **Containers**: inside a container without the host's network namespace the process connector does not
  work; Pro falls back to polling for processes (`status` shows it).

## Licences

A licence is a JSON file signed with the vendor's Ed25519 key. The agent has the vendor public key built in,
so a licence cannot be edited (customer, expiry, features) without breaking the signature.

```
{"format":"AGL1","payload":"<base64 JSON>","signature":"<base64 Ed25519>"}
payload: licence_id, customer, tier, features[], max_machines, issued, expires
```

- After `expires` there is a **14-day grace period** (status warns "EXPIRED ... renew now"), then the machine
  drops to detection only. Nothing is uninstalled.
- `ag-license` is the vendor tool (never ship it to customers):
  ```
  ag-license keygen --out vendor-license                 # once, offline; keep vendor-license.key secret
  ag-license issue --key vendor-license.key --customer "Acme Pty Ltd" --machines 25 --expires 2027-12-31 --out acme.json
  ag-license sign-release --key vendor-license.key --binary attackguard-pro.exe
  ```
- Release builds must embed the real public key: set the GitHub variable `AG_LICENSE_PUBKEY`. Builds without
  it trust the **development key** in `agent-rs/keys/` (anyone can issue licences for those) and print a
  warning in `license show`, `status` and the CI log. See `agent-rs/keys/README.md`.
- `max_machines` is recorded and reported to the console; enforcing seat counts belongs in the console or
  your billing system.

## Console link

Pro uses the Standard agent's protocol unchanged (`/api/v1/ca`, `/enroll`, `/checkin`, `/renew`) and adds
`"edition": "pro"` and `"standard_agent_id"` (read from the Standard agent's `console/agent.json` on the same
machine). The console links the two only if the Standard agent is enrolled and reports from the same address,
and then shows one row "Standard + Pro"; the Pro agent keeps its own page with its alerts and Isolate button.
Pro sends its alerts with rules `pro_ransomware`, `pro_backup_destruction`, `pro_tamper`,
`pro_threat_connection` and `pro_self_modified`, and the isolation status as text ("isolated since ...").
It receives `isolate` (desired state), `console_port` and `threat_ips` (alerts when a process connects to one).
Shared IP blocks are applied by the Standard agent; Pro acknowledges them.

Isolation rules coexist with the Standard agent's own (different names: nft table `attackguard_isolate` and
iptables chains `AG_ISOLATE_IN/OUT`, pf anchor `com.apple/250.AttackGuardIsolation`, Windows rule
"AttackGuard Pro isolation"). Releasing one never removes the other's. When not isolated, Pro removes any of its
rules that another tool restored.

## Files and folders

| | Windows | Linux | macOS |
|---|---|---|---|
| Program | `C:\Program Files\AttackGuardPro\` | `/opt/attackguard-pro/` | `/Library/AttackGuardPro/` |
| Data (settings, licence, alerts, keys) | `C:\ProgramData\AttackGuardPro\` | `/var/lib/attackguard-pro/` | `/Library/Application Support/AttackGuardPro/` |
| Service | `AttackGuardPro` (LocalSystem) | `attackguard-pro.service` | `com.attackguard.pro` |

`config.json` settings: `protected_paths`, `ransomware.{enabled, window_secs, min_files, entropy_threshold,
encrypted_ratio, kill, auto_isolate, allow_exes, canaries}`, `block_backup_destruction`, `sensor` (`auto`/`poll`).

## Building and releasing

```
cd agent-rs
cargo test
cargo build --release          # hardened profile; output in target/release/
```

GitHub Actions workflow `.github/workflows/pro-agent.yml` builds and live-tests on Linux x86_64/arm64 (static
musl binaries that run on any distribution), Windows x86_64 and macOS arm64/x86_64, on every push that touches
`agent-rs/`. Signing steps run when the secrets exist and print "NOT signed" otherwise:

| Secret / variable | For |
|---|---|
| `AG_LICENSE_PUBKEY` (variable) | vendor licence public key embedded in the build |
| `AG_RELEASE_SIGNING_KEY` | writes the signed `attackguard-pro.manifest.json` checked at start-up |
| `WINDOWS_CERT_PFX_BASE64`, `WINDOWS_CERT_PASSWORD` | Authenticode signing (`agent-rs/packaging/windows/sign.ps1`) |
| `APPLE_DEVELOPER_ID`, `APPLE_CERT_P12_BASE64`, `APPLE_CERT_PASSWORD`, `APPLE_ID`, `APPLE_TEAM_ID`, `APPLE_APP_PASSWORD` | Developer ID signing and notarisation (`agent-rs/packaging/macos/sign-notarize.sh`); add `embedded.provisionprofile` once Apple grants Endpoint Security |

## What only the business can arrange

1. A Windows code-signing certificate (OV or EV) for Authenticode.
2. An Apple Developer ID, and a request to Apple for the Endpoint Security entitlement
   (developer.apple.com/contact/request/system-extension/).
3. The vendor licence key pair (`ag-license keygen`), kept offline, and the `AG_LICENSE_PUBKEY` variable.
4. Pricing, the licence terms (EULA) and how licences are delivered to customers.
