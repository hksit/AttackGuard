#!/bin/sh
# AttackGuard installer for Linux and macOS (from the .tar.gz download).
# Usage:  sudo ./install.sh
# Installs to /opt/attackguard (Linux) or /usr/local/attackguard (macOS), adds the
# "attackguard" command, writes a default config (kept on upgrade) and starts the background service.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
[ "$(id -u)" -eq 0 ] || { echo "Please run with sudo: sudo $0"; exit 1; }
[ -x "$HERE/attackguard/attackguard" ] || { echo "attackguard/ app folder not found next to install.sh"; exit 1; }

OS="$(uname -s)"
if [ "$OS" = "Darwin" ]; then
  APP=/usr/local/attackguard; BIN=/usr/local/bin/attackguard
  DATA="/Library/Application Support/AttackGuard"; CONF="$DATA/attackguard.json"
else
  APP=/opt/attackguard; BIN=/usr/local/bin/attackguard
  DATA=/var/lib/attackguard; CONF=/etc/attackguard/attackguard.json
fi

echo "Installing AttackGuard to $APP ..."
if [ "$OS" = "Darwin" ]; then
  launchctl bootout system/com.attackguard.agent 2>/dev/null || true
elif command -v systemctl >/dev/null 2>&1; then
  systemctl stop attackguard 2>/dev/null || true
fi
rm -rf "$APP.new"; mkdir -p "$APP.new"
cp -R "$HERE/attackguard/." "$APP.new/"
cp "$HERE/uninstall.sh" "$APP.new/uninstall.sh"; chmod 755 "$APP.new/uninstall.sh"
for f in README.md LICENSE.txt THIRD-PARTY-NOTICES.txt; do
  if [ -f "$HERE/$f" ]; then cp "$HERE/$f" "$APP.new/"; fi
done
rm -rf "$APP"; mv "$APP.new" "$APP"
chown -R root:"$( [ "$OS" = "Darwin" ] && echo wheel || echo root )" "$APP"
mkdir -p "$(dirname "$BIN")"; ln -sf "$APP/attackguard" "$BIN"

mkdir -p "$DATA"; chmod 700 "$DATA"
"$APP/attackguard" init --system

if [ "$OS" = "Darwin" ]; then
  mkdir -p /etc/pf.anchors
  cp "$HERE/pf-anchor.conf" /etc/pf.anchors/attackguard 2>/dev/null || true
  cp "$HERE/com.attackguard.agent.plist" /Library/LaunchDaemons/com.attackguard.agent.plist
  chown root:wheel /Library/LaunchDaemons/com.attackguard.agent.plist
  chmod 644 /Library/LaunchDaemons/com.attackguard.agent.plist
  mkdir -p /Library/Logs/AttackGuard
  launchctl bootstrap system /Library/LaunchDaemons/com.attackguard.agent.plist
  echo "Service: sudo launchctl print system/com.attackguard.agent"
elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cp "$HERE/attackguard.service" /etc/systemd/system/attackguard.service
  systemctl daemon-reload
  systemctl enable --now attackguard
  echo "Service: systemctl status attackguard"
else
  echo "systemd not found: start it yourself with  attackguard watch"
fi

if [ -f "$HERE/attackguard-console.service" ] && [ "$OS" != "Darwin" ] && [ -d /etc/systemd/system ]; then
  cp "$HERE/attackguard-console.service" /etc/systemd/system/ && systemctl daemon-reload 2>/dev/null || true
fi
# fleet roll-out: sudo ATTACKGUARD_ENROLL=<token> ./install.sh
if [ -n "${ATTACKGUARD_ENROLL:-}" ]; then
  "$APP/attackguard" agent enroll "$ATTACKGUARD_ENROLL" || echo "Could not connect to the console; run: sudo attackguard agent enroll <token>"
fi
"$APP/attackguard" baseline >/dev/null 2>&1 || true
"$APP/attackguard" harden >/dev/null 2>&1 || true
echo
echo "AttackGuard $("$APP/attackguard" --version) installed."
echo "  Config:     $CONF"
echo "  Dashboard:  sudo attackguard open"
echo "  ASD check:  sudo attackguard harden"
echo "  Uninstall:  sudo $APP/uninstall.sh"
