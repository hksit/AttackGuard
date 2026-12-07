# Why AttackGuard?

**For small and mid-sized businesses without a security team.** AttackGuard does three jobs in one small
program that installs in minutes on Windows, Linux and macOS. It **catches attacks** in your logs and explains
them in plain English. It **blocks the attacker** on the computer's own firewall. It **tells you how far you are
from the ASD Essential Eight** and fixes many gaps for you, with one-command undo.

## The problem it solves

Most small businesses in Australia are asked about the ASD Essential Eight by customers, insurers or
government contracts. They usually face two problems:

1. **Attacks happen but nobody sees them.** Password guessing on RDP/SSH, web attacks and new backdoor
   accounts appear in logs that nobody reads.
2. **Hardening is hard to measure.** Essential Eight assessments are often done by consultants, once a year,
   in spreadsheets, and settings drift back afterwards.

AttackGuard handles both on each computer, every day, without a SIEM, a cloud account or a specialist.

## How it compares

| | **AttackGuard** | Microsoft Defender for Business | CrowdStrike Falcon Go | SentinelOne Singularity | Wazuh | CrowdSec | Fail2ban | Huntsman Essential 8 Auditor |
|---|---|---|---|---|---|---|---|---|
| What it is | Attack detection + blocking + E8 hardening agent | Antivirus / EDR | Antivirus / EDR | Antivirus / EDR / XDR | Open-source SIEM / XDR platform | Open-source collaborative IPS | Log-based IP banning | E8 maturity assessment |
| Windows / Linux / macOS | ✔ ✔ ✔ | ✔ ✔ ✔ | ✔ ✔ ✔ | ✔ ✔ ✔ | ✔ ✔ ✔ | ✔ ✔ ✔ | Linux only | not stated |
| Stops malware (antivirus) | ✘ (use alongside one) | ✔ | ✔ | ✔ | partly | ✘ | ✘ | ✘ |
| Login brute-force & web attack detection from logs | ✔ | partly | partly | partly | ✔ | ✔ | ✔ (Linux) | ✘ |
| Blocks attacker IPs on the host firewall | ✔ (opt-in) | ✘ | ✘ | ✘ | ✔ (active response) | ✔ | ✔ | ✘ |
| Essential Eight maturity per strategy (ML0–3) | ✔ every 24 h, per computer | ✘ (Secure Score instead) | ✘ | ✘ | Possible with custom rules | ✘ | ✘ | ✔ |
| Fixes hardening gaps with undo | ✔ 28 fixes | partly (via Intune policies) | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ (to-do list) |
| Alerts when a hardening setting is weakened | ✔ | partly | ✘ | ✘ | ✔ (with set-up) | ✘ | ✘ | on next scan |
| Needs a server / cloud console | ✘ | Cloud (M365) | Cloud | Cloud | Own server cluster | Optional console | ✘ | Server |
| Set-up effort | Minutes, defaults included | Low–medium | Low | Low–medium | High (specialist) | Medium | Medium (Linux admin) | Medium |
| Data leaves the machine | ✘ (only your alerts) | ✔ | ✔ | ✔ | Your server | Signals to the community blocklist | ✘ | Your server |
| Typical price (US list) | Your choice (see below) | $3/user/month | $59.99/device/year | from $179.99/endpoint/year (Complete) | Free (you run it) | Free; paid tiers | Free | From $6,500 |

Sources: [JournalArta endpoint pricing, Nov 2026](https://journalarta.com/en/2026/11/15/endpoint-security-pricing-2026-crowdstrike-sentinelone-defender/),
[CrowdSec Security Engine](https://www.crowdsec.net/security-engine),
[Huntsman Essential 8 Auditor](https://huntsmansecurity.com/products/essential-8-auditor/),
[Wazuh](https://wazuh.com/resources/white-paper/). Ticks reflect public product information as of December 2026 and our reading of it; "partly" means the feature exists in a limited form or needs extra set-up. Check prices and features again before you publish this comparison.

## Where AttackGuard is stronger

1. **Essential Eight on every computer, every day, with fixes.** Assessment tools stop at a score and a
   to-do list. AttackGuard also fixes many items (for example PowerShell logging, LLMNR, WDigest, ASR rules in audit
   mode, SSH and kernel settings), saves the old values, and undoes them with one command.
2. **Detection and response in one small program.** There is no SIEM to build, no rules to write and no cloud tenant.
   It installs in minutes and works on its own.
3. **Plain-English alerts with next steps,** for example "Successful login after 8 failures from 185.220.101.45:
   treat as possibly compromised, reset the password…". Each alert also carries the MITRE ATT&CK technique for IT providers.
4. **Data stays on your computers.** This helps businesses with privacy concerns, regulated data, or no appetite for another cloud console.
5. **Safe by default.** Blocking is opt-in. Private addresses and your allowlist are never blocked. The dashboard is admin-only.
6. **One product for all three operating systems,** including Linux servers. Many SMB tools are Windows-first.

## Where others are stronger, and how to position AttackGuard

- **Antivirus / EDR (Defender, CrowdStrike, SentinelOne)** stop malware, ransomware and exploits in memory.
  AttackGuard does not. Sell AttackGuard **alongside** them, not instead of them. Microsoft Defender is already
  included free in Windows, and AttackGuard checks that it is switched on.
- **Wazuh** is more powerful for organisations with a security team and a central server. AttackGuard is for
  those without one.
- **CrowdSec** has a large community blocklist shared between users. AttackGuard can import a threat-IP list
  (`threat_ip_file`) but has no community network yet.
- **Formal assessments.** AttackGuard gives an indicative self-assessment per computer. Organisation-wide
  items (MFA on cloud services, backup restore tests, privileged access processes) still need a person to
  confirm them, and an accredited assessor for formal certification.

## Suggested pitch

> "AttackGuard watches every PC and server for break-in attempts, blocks attackers automatically, and shows your
> ASD Essential Eight level for each computer, then fixes many of the gaps in one click. It installs in minutes,
> needs no server or security team, and your data never leaves your network."

## Pricing ideas (your decision)

| Model | Example |
|---|---|
| Per device per year | Below EDR pricing so it adds to, not competes with, the antivirus budget |
| Free tier | Detection + E8 report free on up to 3 devices; blocking, fixes and alerts paid |
| MSP edition | Monthly per-device price for IT providers managing many small clients (a central multi-site console is on the roadmap) |

## Roadmap items that would widen the lead

- Central console for many computers/sites (for MSPs), with an organisation-wide Essential Eight report
- PDF report for cyber-insurance questionnaires and customers
- Microsoft 365 / Entra ID checks (MFA, legacy authentication), to cover the MFA strategy properly
- Community / commercial threat-IP feeds
- Signed auto-updates
