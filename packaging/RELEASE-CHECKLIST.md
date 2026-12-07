# AttackGuard commercial release checklist

Items marked **YOU** need a person, a company or money; the rest is done in the code.

## 1. Before the first sale (blocking)

| # | Item | Who | Notes |
|---|---|---|---|
| 1 | **Product name check** | YOU | "AttackGuard" is not cleared. Search trademarks in every country you will sell in (USPTO, EUIPO, WIPO Global Brand Database, India IP office), plus the .com domain and app-store names. Similar older marks exist (e.g. "AtGuard"). To rename, change `AppName`/text in `packaging/windows/attackguard.iss`, `packaging/macos/*`, `packaging/linux/*` and `attackguard/__init__.py`. |
| 2 | **Company details** | YOU | Replace `[YOUR COMPANY NAME]`, `example.com`, `support@example.com` in LICENSE.txt, attackguard.iss, build-linux.sh, attackguard.spec (rpm). |
| 3 | **EULA** | YOU + lawyer | `LICENSE.txt` is a template only. A lawyer should review it, especially the liability limit for a security product. |
| 4 | **Windows code-signing certificate** | YOU | Without it Windows SmartScreen shows "Unknown publisher" and many companies block the installer. Buy an OV or EV code-signing certificate (about USD 200-600/yr; since 2023 these come on a hardware token or cloud HSM such as DigiCert KeyLocker, SSL.com eSigner, or Azure Trusted Signing). Then set `WINDOWS_SIGN_CERT_THUMBPRINT` in the build. |
| 5 | **Apple Developer ID** | YOU | Apple Developer Program (USD 99/yr), then create "Developer ID Application" and "Developer ID Installer" certificates. Without signing + notarization, macOS refuses to open the .pkg. Add GitHub secrets: `MACOS_CERTS_P12_BASE64`, `MACOS_CERTS_PASSWORD`, `MACOS_APP_IDENTITY`, `MACOS_INSTALLER_IDENTITY`, `APPLE_ID`, `APPLE_TEAM_ID`, `APPLE_APP_PASSWORD`. Check that the first signed build passes notarization (PyInstaller apps sometimes need a hardened-runtime entitlements file). |
| 6 | **Linux package signing** | YOU (key) | Create a GPG key for the company; sign the .rpm (`rpm --addsign`) and publish an apt/yum repo, or at least publish `SHA256SUMS.txt` signed with the key. |
| 7 | **Git repository** | YOU | The code is not in a repository yet. Create a private GitHub repo and push it; the build pipeline (`.github/workflows/release.yml`) then builds all installers on every `v*` tag. |
| 8 | **Real-machine testing** | YOU + us | Linux .deb/.rpm/.tar.gz install, upgrade and uninstall are tested. Windows setup.exe and macOS .pkg are built and tested by the pipeline only once the repo exists; also test by hand on Windows 10/11, Windows Server 2019/2022/2025, macOS 14/15. |

## 2. Strongly recommended before selling

- **Licensing / activation**: decide the model (per server, per year, free tier?). Then add license-key checking (offline signed keys are simplest; no phone-home needed).
- **Dashboard login**: the dashboard listens only on 127.0.0.1 with no password. On shared machines (terminal servers) every local user can see it. Add a login before selling to such customers.
- **Auto-update**: currently customers install the new version over the old one (config is kept).
- **Support / privacy**: support email, privacy policy page (the app sends no data home, which is a selling point), vulnerability-report address (security.txt).
- **Antivirus false positives**: PyInstaller apps are sometimes flagged. Signing helps; submit each release to Microsoft (https://www.microsoft.com/wdsi/filesubmission) if flagged.
- **Independent security review** of the product itself before marketing it as a security product.

## 3. What each installer does

| | Windows (`setup.exe`) | macOS (`.pkg`) | Linux (`.deb` / `.rpm` / `.tar.gz`) |
|---|---|---|---|
| Program | `C:\Program Files\AttackGuard` | `/usr/local/attackguard` | `/opt/attackguard` |
| Settings | `C:\ProgramData\AttackGuard\attackguard.json` | `/Library/Application Support/AttackGuard/` | `/etc/attackguard/attackguard.json` |
| Data | `C:\ProgramData\AttackGuard` | same | `/var/lib/attackguard` |
| Background service | Windows service "AttackGuard" (auto start, restarts on failure) | LaunchDaemon `com.attackguard.agent` | systemd `attackguard.service` |
| Command | `attackguard` on PATH | `/usr/local/bin/attackguard` | `/usr/bin/attackguard` |
| Dashboard | Start menu shortcut, http://127.0.0.1:8088 | http://127.0.0.1:8088 | http://127.0.0.1:8088 |
| Upgrade | run new setup.exe; settings kept | open new .pkg; settings kept | `dpkg -i` / `rpm -U` / `install.sh`; settings kept |
| Uninstall | Settings > Apps > AttackGuard, asks whether to delete settings & history | `sudo /usr/local/attackguard/uninstall.sh [--purge]` | `apt remove` (keeps settings) / `apt purge`, `dnf remove`, or `sudo /opt/attackguard/uninstall.sh [--purge]` |
| Clean-up on uninstall | stops + removes service, removes PATH entry, removes every firewall block it added | stops LaunchDaemon, removes pf blocks | stops service, removes firewall blocks it added |

Silent install for IT teams (Windows): `AttackGuard-x.y.z-windows-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`
Silent uninstall: `"C:\Program Files\AttackGuard\unins000.exe" /VERYSILENT`

## 4. Pinned third-party downloads

- WinSW 2.12.0 `WinSW-x64.exe` SHA-256 `05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da` (checked by build-windows.ps1)
