#!/bin/sh
# Builds Linux installers from the PyInstaller output in dist/attackguard:
#   dist/attackguard_<ver>_<arch>.deb       (Debian, Ubuntu)
#   dist/attackguard-<ver>-1.<arch>.rpm     (RHEL, Rocky, Alma, Fedora, SUSE) - needs rpmbuild
#   dist/attackguard-<ver>-linux-<arch>.tar.gz (any distro: sudo ./install.sh)
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$ROOT"
VER="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' attackguard/__init__.py)"
ARCH="$(uname -m)"; DEBARCH="$( [ "$ARCH" = "x86_64" ] && echo amd64 || echo arm64 )"
[ -x dist/attackguard/attackguard ] || { echo "Run PyInstaller first (dist/attackguard missing)"; exit 1; }
DOCS="README.md LICENSE.txt THIRD-PARTY-NOTICES.txt"

# ---- .deb
S="$(mktemp -d)/pkg"
mkdir -p "$S/DEBIAN" "$S/opt/attackguard" "$S/lib/systemd/system" "$S/usr/bin"
cp -a dist/attackguard/. "$S/opt/attackguard/"
cp $DOCS "$S/opt/attackguard/"
cp packaging/linux/attackguard.service packaging/linux/attackguard-console.service "$S/lib/systemd/system/"
ln -s /opt/attackguard/attackguard "$S/usr/bin/attackguard"
cp packaging/linux/debian/postinst packaging/linux/debian/prerm packaging/linux/debian/postrm "$S/DEBIAN/"
SIZE="$(du -sk "$S/opt" | cut -f1)"
cat > "$S/DEBIAN/control" <<CTL
Package: attackguard
Version: $VER
Section: admin
Priority: optional
Architecture: $DEBARCH
Installed-Size: $SIZE
Maintainer: AttackGuard <support@example.com>
Description: Detect, track and block attacks on your own systems
 Watches login, firewall and web logs; detects brute-force, port scans, web
 attacks, backdoor accounts and file tampering; alerts and can block attackers.
CTL
mkdir -p dist
dpkg-deb --root-owner-group --build "$S" "dist/attackguard_${VER}_${DEBARCH}.deb" >/dev/null
echo "Built dist/attackguard_${VER}_${DEBARCH}.deb"

# ---- .rpm
if command -v rpmbuild >/dev/null 2>&1; then
  T="$(mktemp -d)"
  rpmbuild -bb --quiet --define "_topdir $T" --define "ag_version $VER" --define "ag_src $ROOT" \
           packaging/linux/rpm/attackguard.spec
  cp "$T"/RPMS/*/attackguard-*.rpm dist/
  echo "Built $(ls dist/attackguard-*.rpm)"
else
  echo "rpmbuild not found: skipping .rpm"
fi

# ---- tar.gz with install.sh / uninstall.sh
N="attackguard-$VER-linux-$ARCH"; T="$(mktemp -d)"
mkdir -p "$T/$N"
cp -a dist/attackguard "$T/$N/attackguard"
cp packaging/unix/install.sh packaging/unix/uninstall.sh packaging/linux/attackguard.service packaging/linux/attackguard-console.service $DOCS "$T/$N/"
tar -C "$T" -czf "dist/$N.tar.gz" "$N"
echo "Built dist/$N.tar.gz"
