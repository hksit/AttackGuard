# Licence signing keys

`dev-license.key` / `dev-license.pub` are a **development key pair**, committed on purpose so tests and local
builds can issue licences. Anyone can read the private half, so a build that trusts it accepts licences anyone
can make. `attackguard-pro license show` prints `DEVELOPMENT KEY` for such builds.

For release builds:

1. Make the real vendor key once, offline: `ag-license keygen --out vendor-license` (writes `vendor-license.key`
   and `vendor-license.pub`). Keep the `.key` file off GitHub, in a password manager or hardware token.
2. Put the hex in `vendor-license.pub` into the GitHub Actions repository variable `AG_LICENSE_PUBKEY`.
   `build.rs` embeds that key instead of the dev key. The release job refuses to build with the dev key.
3. Issue customer licences with `ag-license issue --key vendor-license.key ...`.
