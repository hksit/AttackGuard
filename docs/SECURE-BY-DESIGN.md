# AttackGuard and ASD / ACSC "Secure by Design"

ASD's ACSC and partner agencies ask software makers to take ownership of customer security, be transparent,
and ship products that are secure by default. This is how AttackGuard applies that guidance.

| Principle | What AttackGuard does | Status |
|---|---|---|
| **Secure by default** | Blocking is off until the customer turns it on ("suggest" mode). The dashboard listens on 127.0.0.1 only and needs an access key that only administrators can read (`attackguard open`). Settings, history and the key are readable only by Administrators/SYSTEM (Windows) or root (Linux/macOS). | Done |
| **No default passwords** | There are no built-in accounts. The dashboard key is random (256-bit) and created on each machine at install. | Done |
| **Least privilege & safe changes** | Read-only by default. Every hardening fix is opt-in, shows what it will change, saves the old value, and can be undone (`attackguard harden --undo`). Risky changes are labelled "moderate". SSH hardening is validated with `sshd -t` and never disables root login if no other admin exists. | Done |
| **Memory-safe language** | Written in Python (memory-safe); no C extensions of our own. | Done |
| **Minimal attack surface / supply chain** | One third-party Python package at runtime: `cryptography` (PyCA, for the console's certificates), pinned to >= 42 and listed in the SBOM. The only bundled third-party binary (WinSW) is pinned by SHA-256 in the build. Builds run in GitHub Actions from source. | Done |
| **Protect against web attacks on the dashboard** | Output escaped (no HTML injection from attacker-controlled log lines), Content-Security-Policy, X-Frame-Options DENY, nosniff, HttpOnly + SameSite=Strict session cookie, custom header required for changes (CSRF). | Done |
| **No data leaves the machine** | No telemetry. Alerts go only to the email/webhook the customer configures. Secrets are read from environment variables, not the config file. | Done |
| **Central console** | Mutual TLS with a per-customer CA; agent keys created on the machine; enrolment tokens one-time, hashed, expiring and pinned to the console certificate; revocation; password + TOTP for every admin with lockout; viewer/admin roles; CSRF tokens, strict CSP, `__Host-` cookies; admin source-address allowlist; audit log; Linux service with no capabilities. See [CONSOLE.md](CONSOLE.md). | Done |
| **Logging of its own actions** | Blocks and hardening fixes are recorded with time and old values (`blocks` table, `hardening-undo.json`). | Done |
| **Vulnerability disclosure** | SECURITY.md with a reporting address and response targets. | Done (set the real address before release) |
| **SBOM** | The release pipeline produces a CycloneDX SBOM of the build environment. | Done |
| **Code signing** | Windows Authenticode and Apple notarisation are wired into the build; they need the company's certificates. | Needs certificates |
| **Independent security testing** | Recommended before marketing as a security product (penetration test of the dashboard and installers). | To do |
| **Secure updates** | Customers update by installing a newer signed package; settings are kept. Automatic in-app updates are not built yet. | Planned |
