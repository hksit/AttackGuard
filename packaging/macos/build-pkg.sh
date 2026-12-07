#!/bin/sh
# Builds AttackGuard-<version>.pkg on macOS from the PyInstaller output in dist/attackguard.
# Optional signing (needs an Apple Developer ID):
#   MACOS_INSTALLER_IDENTITY="Developer ID Installer: Your Company (TEAMID)"
#   Notarize afterwards:  xcrun notarytool submit dist/AttackGuard-*.pkg --keychain-profile AC_PROFILE --wait
#                         xcrun stapler staple dist/AttackGuard-*.pkg
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$ROOT"
ARCH="$(uname -m)"
VER="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' attackguard/__init__.py)"
STAGE="$(mktemp -d)"
mkdir -p "$STAGE/root/usr/local/attackguard" "$STAGE/root/Library/LaunchDaemons"
cp -R dist/attackguard/. "$STAGE/root/usr/local/attackguard/"
cp packaging/unix/uninstall.sh packaging/macos/pf-anchor.conf README.md LICENSE.txt THIRD-PARTY-NOTICES.txt \
   "$STAGE/root/usr/local/attackguard/"
cp packaging/macos/com.attackguard.agent.plist "$STAGE/root/Library/LaunchDaemons/"
pkgbuild --root "$STAGE/root" --scripts packaging/macos/scripts --identifier com.attackguard.pkg \
         --version "$VER" --install-location / "$STAGE/AttackGuard-component.pkg"
mkdir -p "$STAGE/res"; cp LICENSE.txt "$STAGE/res/license.txt"
cat > "$STAGE/distribution.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>AttackGuard $VER</title>
  <license file="license.txt"/>
  <options customize="never" require-scripts="true" hostArchitectures="$ARCH"/>
  <domains enable_localSystem="true"/>
  <choices-outline><line choice="default"/></choices-outline>
  <choice id="default" title="AttackGuard"><pkg-ref id="com.attackguard.pkg"/></choice>
  <pkg-ref id="com.attackguard.pkg" version="$VER">AttackGuard-component.pkg</pkg-ref>
</installer-gui-script>
XML
mkdir -p dist
productbuild --distribution "$STAGE/distribution.xml" --resources "$STAGE/res" --package-path "$STAGE" \
             ${MACOS_INSTALLER_IDENTITY:+--sign "$MACOS_INSTALLER_IDENTITY"} "dist/AttackGuard-$VER-macos-$(uname -m).pkg"
echo "Built dist/AttackGuard-$VER-macos-$(uname -m).pkg"
