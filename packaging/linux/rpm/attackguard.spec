Name:           attackguard
Version:        %{ag_version}
Release:        1
Summary:        Detect, track and block attacks on your own systems
License:        Proprietary
URL:            https://example.com/attackguard
AutoReqProv:    no
%define __strip /bin/true
%define debug_package %{nil}
%define _build_id_links none

%description
AttackGuard watches login, firewall and web logs, detects brute-force, port scans,
web attacks, backdoor accounts and file tampering, alerts you and can block attackers.

%install
mkdir -p %{buildroot}/opt/attackguard %{buildroot}/usr/lib/systemd/system %{buildroot}/usr/bin
cp -a %{ag_src}/dist/attackguard/. %{buildroot}/opt/attackguard/
cp %{ag_src}/README.md %{ag_src}/LICENSE.txt %{ag_src}/THIRD-PARTY-NOTICES.txt %{buildroot}/opt/attackguard/
cp %{ag_src}/packaging/linux/attackguard.service %{ag_src}/packaging/linux/attackguard-console.service %{buildroot}/usr/lib/systemd/system/
ln -s /opt/attackguard/attackguard %{buildroot}/usr/bin/attackguard

%files
/opt/attackguard
/usr/bin/attackguard
/usr/lib/systemd/system/attackguard.service
/usr/lib/systemd/system/attackguard-console.service

%post
mkdir -p /var/lib/attackguard /etc/attackguard
chmod 700 /var/lib/attackguard /etc/attackguard
/opt/attackguard/attackguard init --system
/opt/attackguard/attackguard baseline >/dev/null 2>&1 || :
/opt/attackguard/attackguard harden >/dev/null 2>&1 || :
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload; systemctl enable attackguard >/dev/null 2>&1 || :; systemctl restart attackguard || :
fi

%preun
if [ -d /run/systemd/system ]; then systemctl stop attackguard attackguard-console >/dev/null 2>&1 || :; fi
if [ $1 -eq 0 ]; then
  if [ -d /run/systemd/system ]; then systemctl disable attackguard attackguard-console >/dev/null 2>&1 || :; fi
  /opt/attackguard/attackguard unblock --all || :
fi

%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || :; fi
if [ $1 -eq 0 ]; then
  echo "AttackGuard removed. Config and history kept in /etc/attackguard and /var/lib/attackguard."
fi
