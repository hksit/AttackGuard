#!/bin/sh
# AttackGuard uninstaller for Linux and macOS (tar.gz and .pkg installs).
# Usage:  sudo /opt/attackguard/uninstall.sh [--purge]
#   default:  removes the program and service, removes firewall blocks it added, KEEPS config and alert history
#   --purge:  also deletes config and alert history
set -eu
[ "$(id -u)" -eq 0 ] || { echo "Please run with sudo: sudo $0 $*"; exit 1; }
PURGE=0; [ "${1:-}" = "--purge" ] && PURGE=1
OS="$(uname -s)"
if [ "$OS" = "Darwin" ]; then
  APP=/usr/local/attackguard; DATA="/Library/Application Support/AttackGuard"; CONFDIR="$DATA"
else
  APP=/opt/attackguard; DATA=/var/lib/attackguard; CONFDIR=/etc/attackguard
fi

echo "Stopping AttackGuard ..."
if [ "$OS" = "Darwin" ]; then
  launchctl bootout system/com.attackguard.agent 2>/dev/null || true
  rm -f /Library/LaunchDaemons/com.attackguard.agent.plist
elif command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now attackguard attackguard-console 2>/dev/null || true
  rm -f /etc/systemd/system/attackguard.service /etc/systemd/system/attackguard-console.service
  systemctl daemon-reload 2>/dev/null || true
fi

if [ -x "$APP/attackguard" ]; then
  echo "Removing firewall blocks added by AttackGuard ..."
  "$APP/attackguard" unblock --all || echo "  (some blocks could not be removed; see above)"
fi
if [ "$OS" = "Darwin" ]; then rm -f /etc/pf.anchors/attackguard; fi

rm -f /usr/local/bin/attackguard
rm -rf "$APP"
if [ $PURGE -eq 1 ]; then
  rm -rf "$DATA" "$CONFDIR"
  echo "AttackGuard removed, including config and alert history."
else
  echo "AttackGuard removed. Config and alert history kept in $CONFDIR and $DATA (use --purge to delete)."
fi
if [ "$OS" = "Darwin" ]; then pkgutil --forget com.attackguard.pkg >/dev/null 2>&1 || true; fi
