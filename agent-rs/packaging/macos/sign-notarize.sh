#!/bin/bash
# Developer ID signing (hardened runtime) and notarisation for the macOS agent.
#   packaging/macos/sign-notarize.sh dist/attackguard-pro
# Needs: DEVID ("Developer ID Application: Name (TEAMID)"), P12 (base64 of the .p12), P12PW, APPLE_ID, TEAM, APPPW
# (app-specific password). If packaging/macos/embedded.provisionprofile exists (it is issued by Apple once the
# Endpoint Security entitlement is granted), the binary is wrapped in AttackGuardPro.app with the profile and
# signed WITH the entitlement; otherwise it is signed without it and uses the polling sensor.
set -euo pipefail
BIN="$1"
HERE=$(cd "$(dirname "$0")" && pwd)
KC="$RUNNER_TEMP/signing.keychain-db"
security create-keychain -p ci "$KC"
security set-keychain-settings -lut 3600 "$KC"
security unlock-keychain -p ci "$KC"
echo "$P12" | base64 --decode > "$RUNNER_TEMP/cert.p12"
security import "$RUNNER_TEMP/cert.p12" -k "$KC" -P "$P12PW" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k ci "$KC" >/dev/null
security list-keychains -d user -s "$KC" login.keychain-db
OUT=$(dirname "$BIN")
if [ -f "$HERE/embedded.provisionprofile" ]; then
  APP="$OUT/AttackGuardPro.app"
  mkdir -p "$APP/Contents/MacOS"
  cp "$BIN" "$APP/Contents/MacOS/attackguard-pro"
  cp "$HERE/embedded.provisionprofile" "$APP/Contents/embedded.provisionprofile"
  cat > "$APP/Contents/Info.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.attackguard.pro</string>
<key>CFBundleExecutable</key><string>attackguard-pro</string><key>CFBundleName</key><string>AttackGuard Pro</string>
<key>CFBundlePackageType</key><string>APPL</string><key>LSUIElement</key><true/></dict></plist>
PL
  codesign --force --options runtime --timestamp --entitlements "$HERE/entitlements.plist" --sign "$DEVID" "$APP"
  TARGET="$APP"
else
  echo "::warning::No embedded.provisionprofile: signing WITHOUT the Endpoint Security entitlement (polling sensor)."
  codesign --force --options runtime --timestamp --sign "$DEVID" "$BIN"
  TARGET="$BIN"
fi
codesign --verify --strict --verbose=2 "$TARGET"
ditto -c -k --keepParent "$TARGET" "$OUT/notarize.zip"
xcrun notarytool submit "$OUT/notarize.zip" --apple-id "$APPLE_ID" --team-id "$TEAM" --password "$APPPW" --wait
rm -f "$OUT/notarize.zip" "$RUNNER_TEMP/cert.p12"
