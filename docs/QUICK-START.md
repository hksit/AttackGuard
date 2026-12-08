# AttackGuard quick start guide

Version 0.2 · Windows, Linux, macOS · About 10 minutes

This guide gets one computer protected. The [user manual](USER-MANUAL.md) explains every option.

## Step 1. Download

Open the [latest release](https://github.com/hksit/AttackGuard/releases/latest) and download the file for your computer:

| Computer | File |
|---|---|
| Windows 10 / 11, Windows Server 2016–2025 | `AttackGuard-0.2.0-windows-x64-setup.exe` |
| Mac with Apple Silicon (M1 or newer) | `AttackGuard-0.2.0-macos-arm64.pkg` |
| Mac with Intel processor | `AttackGuard-0.2.0-macos-x86_64.pkg` |
| Ubuntu / Debian | `attackguard_0.2.0_amd64.deb` (or `_arm64.deb`) |
| RHEL / Rocky / Alma / Fedora | `attackguard-0.2.0-1.x86_64.rpm` (or `.aarch64.rpm`) |
| Any other Linux | `attackguard-0.2.0-linux-x86_64.tar.gz` |

To check the download is genuine, compare its SHA-256 with `SHA256SUMS.txt` on the same release page.

## Step 2. Install

**Windows:** run the setup file and click **Install**. Leave **"Turn on the Windows logging AttackGuard needs"** ticked.

**macOS:** open the `.pkg` file and follow the installer.

**Linux:**

    sudo apt install ./attackguard_0.2.0_amd64.deb          # Ubuntu / Debian
    sudo dnf install ./attackguard-0.2.0-1.x86_64.rpm       # RHEL family

AttackGuard now runs in the background, starts with the computer and restarts itself if it stops.

## Step 3. Open the dashboard

**Windows:** Start menu > **AttackGuard Dashboard**. **Linux / macOS:** `sudo attackguard open`

The dashboard only opens for administrators. If you see a "locked" page, use the shortcut or command above
instead of typing the address.

![Dashboard](images/01-dashboard.png)

## Step 4. Check your ASD Essential Eight score

**Windows:** Start menu > **AttackGuard ASD Hardening Report**. **Linux / macOS:** `sudo attackguard harden`

You get a maturity level (ML0 to ML3) for each of the eight strategies and a **How to fix** for every failed item.
To let AttackGuard apply the low-risk fixes for you (each one can be undone):

    attackguard harden --fix safe       # asks before changing anything
    attackguard harden --undo           # puts everything back

On Windows, run these in a terminal opened **as Administrator**.

## Step 5. See what an attack looks like (optional)

The demo reads sample attack logs and changes nothing on your computer:

    attackguard demo --out demo
    attackguard dashboard --db demo/demo.db --open

## Step 6. Choose how to respond to attackers

By default AttackGuard **suggests** firewall blocks and you decide. To block high and critical attackers
automatically, edit the settings file and set `"response": {"mode": "auto"}`:

| Computer | Settings file |
|---|---|
| Windows | `C:\ProgramData\AttackGuard\attackguard.json` |
| macOS | `/Library/Application Support/AttackGuard/attackguard.json` |
| Linux | `/etc/attackguard/attackguard.json` |

Before you do, add your office, VPN and monitoring addresses to `allowlist`. AttackGuard never blocks private
(LAN) addresses. To remove a block: `attackguard unblock 203.0.113.7`, or `attackguard unblock --all`.

## Step 7. Get alerts

Add your email or Teams/Slack webhook to the `alerts` section of the same settings file (manual, section 8),
then restart the AttackGuard service.

## Need help?

| Problem | Where |
|---|---|
| Something does not work | [User manual, section 11: Troubleshooting](USER-MANUAL.md#11-troubleshooting) |
| Uninstall | [User manual, section 10](USER-MANUAL.md#10-upgrade-and-uninstall). Uninstalling removes every firewall block AttackGuard added. |
| How it was tested | [Test report](TEST-REPORT.md) |
| Report a security problem | [SECURITY.md](../SECURITY.md) |
