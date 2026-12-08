# AttackGuard Console: one dashboard for all your machines

Each AttackGuard installation protects its own computer. The **AttackGuard Console** joins them up: every Windows,
Linux and macOS machine reports to one web dashboard, so you see all alerts and ASD Essential Eight results in one
place, and can block an attacker on every machine at once.

![Console overview](images/42-console-overview.png)

## What it gives you

| | |
|---|---|
| **All machines in one place** | Online / offline status, open alerts, AttackGuard version, and the Essential Eight maturity of every machine side by side. |
| **One alert list** | Alerts from every machine, searchable by IP, user, machine or text. Resolve them one at a time or in bulk. |
| **Block everywhere** | Block an address once and every machine adds it to its own firewall within a minute (Windows Firewall, ufw, firewalld, iptables, macOS pf). Unblock just as quickly. Temporary blocks expire by themselves. |
| **Automatic team defence** | When one machine sees a critical attack (for example a successful login after password guessing), the attacker is blocked on all machines. An address that attacks two or more of your machines raises a "campaign" alert and is blocked everywhere. Both rules can be changed or turned off. |
| **Attackers inside your network** | Alerts from a device on your own network are marked "Inside your network" and raised one level (internal password guessing is critical). One inside device attacking 2+ machines raises a critical alert. After a 7-day learning period, an account's first remote login from a new inside address is reported. LAN addresses can be blocked on every machine; each machine still never blocks its own addresses, gateway or DNS, and the console never blocks itself or the admin's PC. |
| **One-click isolation** | Cut a compromised Windows, Linux or Mac machine off the network from its page, leaving only its link to the console; release it the same way. Optionally automatic when a machine running AttackGuard attacks others. Emergency local release: `attackguard agent release`. |
| **Protected list with MFA** | Addresses that are never blocked (servers, admin PCs, network gear). Changing it needs a fresh authenticator code, is audited and raises an alert. A change to a machine's own allowlist also raises an alert. |
| **Standard and Pro editions** | A machine running both the Standard agent and the AttackGuard Pro agent is shown as one machine with an Edition column (Standard, Standard + Pro, Pro). The link is accepted only when both agents report from the same address. |
| **"Machine stopped reporting" alert** | Attackers often stop security tools. If a machine goes quiet for 10 minutes you get an alert. |
| **Essential Eight across the business** | For each of the eight strategies: the lowest maturity level among your machines and how many machines are at ML0, ML1, ML2 and ML3. Open any machine for its full ASD report and the exact fixes. |
| **Alerts where you work** | Email (Microsoft 365, Google Workspace, any SMTP), Microsoft Teams, Slack, any HTTPS webhook (ticketing / PSA), and syslog in CEF or JSON for a SIEM (Microsoft Sentinel, Splunk, Elastic, Wazuh, Graylog, QRadar). Each has its own minimum severity and a "send test" button. |
| **Threat-intelligence IP feeds** | The console downloads IP block lists (abuse.ch Feodo Tracker, Spamhaus DROP, CINS Army, or your own HTTPS list) and sends them to every machine. Any contact from those addresses raises a "Known-bad IP" alert. |
| **Audit log** | Every sign-in, failed sign-in and change (blocks, settings, users, enrolments) with user, time and address. |

AttackGuard detects attacks from logs and hardening settings. It does not scan files for malware or watch
processes in the kernel, so it complements, and does not replace, antivirus / EDR such as Microsoft Defender.

## Set up the console (10 minutes)

Pick one always-on machine that every other machine can reach: a small Linux VM or a Windows server is ideal.
The console is part of the normal AttackGuard install; nothing else to download.

1. **Create it.** Give the DNS name and/or IP address the other machines will use:

   ```bash
   sudo attackguard console init --name console.office.local,192.168.1.10
   ```

   Windows (Administrator command prompt): `attackguard console init --name console.office.local,192.168.1.10`

2. **Add yourself as admin.** You are asked for a password (12+ characters; a passphrase is easiest). You get a
   key to add to an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password, ...):

   ```bash
   sudo attackguard console add-user yourname
   ```

3. **Start it as a service.**
   * Linux: `sudo systemctl enable --now attackguard-console`
   * Windows: `"C:\Program Files\AttackGuard\attackguard-console-service.exe" install` then `... start`
   * Or run it in a terminal to try it: `attackguard console serve`

4. **Open the web console** at `https://console.office.local:8444/` and sign in with your password and the
   6-digit code from your authenticator app. Your browser will warn about the certificate until you install the
   console's CA certificate (link on the *Add machines* page) as a trusted root on admin PCs, or put your own
   certificate in `console.json` (`admin_cert`, `admin_key`).

5. **Allow the ports** on the console machine's firewall: **8443** from your machines (agents), **8444** from admin
   PCs only. By default the web console only accepts private (office/VPN) addresses; change `admin_allow` in
   `console.json` to narrow it further. Do not expose 8444 to the internet.

## Add machines

![Add machines](images/47-console-add-machines.png)

1. Install AttackGuard on the machine as usual.
2. In the console, open **Add machines** and create an enrolment token. A token can be for one machine or for up
   to 500 (for a roll-out), and expires after 4 hours to 7 days.
3. On the machine, as Administrator / root:

   ```bash
   sudo attackguard agent enroll AG1.xxxxx...
   ```

   The machine appears under **Machines** within a minute. No restart needed.

**Rolling out to many machines:**

* Windows (Intune, Group Policy, RMM): `AttackGuard-<ver>-windows-x64-setup.exe /VERYSILENT /ENROLL=AG1.xxxxx`
* Linux / macOS tar.gz: `sudo ATTACKGUARD_ENROLL=AG1.xxxxx ./install.sh`
* .deb / .rpm / .pkg: install, then `sudo attackguard agent enroll AG1.xxxxx`

Other agent commands: `attackguard agent status`, `attackguard agent sync` (check in now),
`attackguard agent leave` (disconnect, remove the blocks the console added and release isolation),
`attackguard agent release` (emergency: release network isolation without the console).

## Day to day

* **Overview**: machines online/offline, open critical and high alerts, a 14-day alert chart, the machines that need
  attention, the top attacking addresses (with a *Block everywhere* button) and Essential Eight across all machines.
* **Machines**: every machine with its Essential Eight levels. Click one for details, its recent alerts, the
  shared blocks applied on it, and its full ASD report.
* **Alerts**: filter, search and resolve. Viewers can resolve alerts; only admins can change anything else.
* **Blocking**: block or unblock an address everywhere; set automatic blocking rules, LAN blocking, automatic
  isolation and your protected (never-block) list. Loopback, the console and your own PC are never blocked.
* **Machine page > Contain a compromised machine**: *Isolate machine* / *Release from isolation*.
* **Alerts & feeds**: email / Teams / Slack / webhook / SIEM settings, and the threat-intelligence feeds.
* **Users**: add admins and viewers, unlock accounts. **Audit log**: who changed what.

![Machines](images/43-console-machines.png)

On each machine, `"console": {"apply_shared_blocks": "auto" | "suggest" | "off"}` in `attackguard.json` controls
whether console blocks are applied to its firewall automatically (default), only written to
`blocklist-commands.txt` for you to run, or ignored.

## Isolation: what happens on each OS

| OS | Isolate | Release |
|---|---|---|
| Linux | iptables/ip6tables chain `AG_ISOLATE`: only loopback and TCP to the console on port 8443 | chain removed |
| Windows | current firewall rules exported, then block inbound and outbound with one allow rule for the console | exported rules restored |
| macOS | pf anchor `attackguard`: block all except loopback and the console | anchor rules reloaded |

While isolated, the machine reaches the console by its last known IP address (DNS is blocked) and still checks
the console's certificate by name. The isolation is re-applied if the service restarts.
See the [user manual, section 13](USER-MANUAL.md) for step-by-step instructions.

## How it is secured

| | |
|---|---|
| **Mutual TLS** | The console runs its own certificate authority. Each machine creates its own private key (EC P-256) on the machine; only a signing request is sent. Every check-in uses TLS 1.2+ with both sides proving who they are. A machine's certificate identifies it by a random id the console assigned, not by a name it chose. |
| **No interception at enrolment** | The enrolment token carries the console's certificate fingerprint. The machine refuses to enrol if the console it reaches has a different certificate. |
| **One-time, expiring tokens** | Tokens are stored only as hashes, are limited to a number of machines, expire, and are rate-limited per source address. |
| **Revocation** | Revoking a machine in the console stops it at once (its certificate is no longer accepted). Certificates are valid for one year and renew themselves 30 days before expiry. |
| **Admin sign-in** | Password (scrypt hash, 12+ characters) **and** authenticator-app code (TOTP) for every user, with no way to skip it. Codes cannot be reused. 5 failures lock the account for 15 minutes; 20 failures from one address block that address for 10 minutes. Sessions end after 30 minutes idle or 12 hours. |
| **Web protections** | HTTPS only, `__Host-` session cookie (Secure, HttpOnly, SameSite=Strict), CSRF token on every change, strict Content-Security-Policy (no inline script), HSTS, frame blocking, admin access limited to allowed source networks. Everything a machine reports is shown as text, never as HTML, so attacker-controlled log lines cannot run in the admin's browser. |
| **Least privilege** | Viewer and admin roles. On Linux the console service runs with no capabilities, a read-only file system except its own folder, and no privilege escalation. Key files are readable only by the service. |
| **Secrets** | SMTP passwords and webhook URLs are never sent back to the browser. |
| **Resilience** | Alerts wait on the machine while the console is unreachable and are sent when it returns (no loss, no duplicates). Detection and blocking on each machine keep working without the console. |

## Performance

* **On each machine:** one HTTPS request a minute (compressed), on its own background thread so detection never waits.
  The full threat-intel list is only sent when it changes.
* **Console:** a single process using about 50 MB of memory. On one CPU core it handled about 180 check-ins a
  second (median 50 ms) in testing, which is enough for thousands of machines at the default one-minute interval.
  Data is kept in SQLite (WAL mode); alerts older than `retention_days` (default 365) are removed automatically.

## Files and settings

The console keeps everything in one folder: `/var/lib/attackguard/console-server` (Linux),
`C:\ProgramData\AttackGuard\console-server` (Windows) or `/Library/Application Support/AttackGuard/console-server`
(macOS). **Back up this folder**: it holds the CA key; if it is lost every machine must enrol again.

`console.json`:

| Setting | Default | Meaning |
|---|---|---|
| `names` | from `init --name` | DNS names / IPs in the console's certificate (agents must use one of them) |
| `agent_port` / `admin_port` | 8443 / 8444 | ports for machines / for the web console |
| `agent_host` / `admin_host` | 0.0.0.0 | listen address (use `::` for IPv6) |
| `admin_allow` | private networks | source networks allowed to open the web console |
| `admin_cert` / `admin_key` | (console CA) | your own certificate for the web console |
| `checkin_seconds` | 60 | how often machines check in |
| `retention_days` | 365 | how long alerts are kept |
| `session_idle_minutes` / `session_max_hours` | 30 / 12 | sign-in session limits |
| `feed_refresh_hours` | 6 | how often threat feeds are downloaded |

Command line: `attackguard console init | add-user <name> [--role viewer] | token [--uses N --hours H] | unlock <name> | serve`,
all with `--dir <folder>` to use a folder other than the default.

## Limits and next steps

* Each machine still needs AttackGuard installed; the console does not install it remotely (use your RMM, Intune or
  Group Policy with the silent install above).
* Threat-feed providers have their own terms; check them for commercial use before turning a feed on.
* Planned: signed automatic updates pushed from the console, running hardening fixes from the console, per-group
  policies, and a hosted (multi-customer) edition for MSPs.
