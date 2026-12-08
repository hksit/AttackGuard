"""Network isolation of a compromised machine (ordered from the AttackGuard Console).

While isolated the machine can talk only to the console (so it keeps reporting and can be released) and to
itself (loopback). Everything else, in and out, is dropped, including connections that are already open,
such as an attacker's remote session.

  Linux:   a dedicated iptables/ip6tables chain (AG_ISOLATE) jumped to first from INPUT and OUTPUT
  Windows: the whole firewall policy is exported, then set to block inbound always and outbound by default
           with every outbound allow rule disabled except one for the console; release imports the export
  macOS:   pf rules loaded into the "attackguard" anchor; release reloads the normal anchor file
"""
from __future__ import annotations

import ipaddress
import os
import platform
import subprocess

CHAIN = "AG_ISOLATE"
WIN_RULE = "AttackGuard isolation - console link"


def _v(ip):
    return ipaddress.ip_address(ip).version


def linux_commands(console_ips, port):
    cmds = []
    for tool, ver in (("iptables", 4), ("ip6tables", 6)):
        ips = [i for i in console_ips if _v(i) == ver]
        cmds += [[tool, "-N", CHAIN], [tool, "-F", CHAIN],
                 [tool, "-A", CHAIN, "-i", "lo", "-j", "ACCEPT"], [tool, "-A", CHAIN, "-o", "lo", "-j", "ACCEPT"]]
        for ip in ips:
            cmds += [[tool, "-A", CHAIN, "-d", ip, "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"],
                     [tool, "-A", CHAIN, "-s", ip, "-p", "tcp", "--sport", str(port), "-j", "ACCEPT"]]
        cmds += [[tool, "-A", CHAIN, "-j", "DROP"],
                 [tool, "-I", "INPUT", "1", "-j", CHAIN], [tool, "-I", "OUTPUT", "1", "-j", CHAIN]]
    return cmds


def linux_release_commands():
    cmds = []
    for tool in ("iptables", "ip6tables"):
        cmds += [[tool, "-D", "INPUT", "-j", CHAIN], [tool, "-D", "OUTPUT", "-j", CHAIN],
                 [tool, "-F", CHAIN], [tool, "-X", CHAIN]]
    return cmds


def windows_commands(console_ips, port, backup):
    return [["netsh", "advfirewall", "export", backup],
            ["netsh", "advfirewall", "set", "allprofiles", "state", "on"],
            ["netsh", "advfirewall", "firewall", "set", "rule", "name=all", "dir=out", "new", "enable=no"],
            ["netsh", "advfirewall", "firewall", "add", "rule", f"name={WIN_RULE}", "dir=out", "action=allow",
             "protocol=TCP", f"remoteip={','.join(console_ips)}", f"remoteport={port}"],
            ["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinboundalways,blockoutbound"]]


def windows_release_commands(backup):
    return [["netsh", "advfirewall", "import", backup]]


def macos_rules(console_ips, port):
    return ("table <attackguard> persist\nblock drop in quick from <attackguard>\n"
            "pass quick on lo0 all\n"
            f"pass out quick proto tcp to {{ {' '.join(console_ips)} }} port {port} keep state\n"
            "block drop quick all\n")


def _run(c, check=True):
    return subprocess.run(c, check=check, capture_output=True, timeout=60, text=True)


def isolate(console_ips, port, state_dir):
    """Apply isolation. Raises on failure (after undoing a half-applied change)."""
    if not console_ips:
        raise RuntimeError("console address unknown; not isolating (it would cut the console link)")
    system = platform.system()
    if system == "Linux":
        release(state_dir, quiet=True)
        try:
            for c in linux_commands(console_ips, port):
                if c[1] == "-N":
                    _run(c, check=False)            # chain may exist already
                elif c[0] == "ip6tables" and not _has("ip6tables"):
                    continue
                else:
                    _run(c)
        except Exception:
            release(state_dir, quiet=True)
            raise
    elif system == "Windows":
        backup = os.path.join(state_dir, "pre-isolation.wfw")
        if os.path.exists(backup):   # already isolated earlier: restore first so the backup stays the original
            _run(windows_release_commands(backup)[0], check=False)
            os.remove(backup)
        try:
            for c in windows_commands(console_ips, port, backup):
                _run(c)
        except Exception:
            if os.path.exists(backup):
                _run(windows_release_commands(backup)[0], check=False)
            raise
    elif system == "Darwin":
        path = os.path.join(state_dir, "isolate.pf")
        with open(path, "w") as f:
            f.write(macos_rules(console_ips, port))
        _run(["pfctl", "-a", "attackguard", "-f", path])
        _run(["pfctl", "-E"], check=False)
    else:
        raise RuntimeError(f"isolation is not supported on {system}")


def release(state_dir, quiet=False):
    system = platform.system()
    errors = []
    if system == "Linux":
        for c in linux_release_commands():
            if c[0] == "ip6tables" and not _has("ip6tables"):
                continue
            r = _run(c, check=False)
            if r.returncode and not quiet and c[1] == "-X":
                errors.append(r.stderr.strip())
    elif system == "Windows":
        backup = os.path.join(state_dir, "pre-isolation.wfw")
        if os.path.exists(backup):
            r = _run(windows_release_commands(backup)[0], check=False)
            if r.returncode:
                errors.append(r.stdout.strip() or r.stderr.strip())
            else:
                os.remove(backup)
    elif system == "Darwin":
        anchor = "/etc/pf.anchors/attackguard"
        if os.path.exists(anchor):
            _run(["pfctl", "-a", "attackguard", "-f", anchor], check=False)
        else:
            _run(["pfctl", "-a", "attackguard", "-F", "rules"], check=False)
    if errors and not quiet:
        raise RuntimeError("; ".join(errors))


def is_isolated():
    if platform.system() == "Linux":
        return _run(["iptables", "-C", "INPUT", "-j", CHAIN], check=False).returncode == 0
    return None


def _has(exe):
    import shutil
    return bool(shutil.which(exe))


# ---------------------------------------------------------------- addresses never to block on this machine
def is_local_address(ip):
    """True if `ip` belongs to this machine (any interface): binding to it only works for our own addresses."""
    import socket
    try:
        fam = socket.AF_INET6 if ipaddress.ip_address(ip).version == 6 else socket.AF_INET
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.bind((ip, 0))
        return True
    except (OSError, ValueError):
        return False


def local_protected():
    """This machine's own addresses, default gateway and DNS servers (best effort, no errors)."""
    out = set()
    import socket
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            out.add(info[4][0])
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:   # address used to reach the internet
            s.connect(("192.0.2.1", 9))
            out.add(s.getsockname()[0])
    except OSError:
        pass
    system = platform.system()
    try:
        if system == "Linux" and os.path.exists("/proc/net/route"):
            with open("/proc/net/route") as f:
                for line in f.readlines()[1:]:
                    p = line.split()
                    if len(p) > 2 and p[1] == "00000000" and p[2] != "00000000":
                        out.add(socket.inet_ntoa(bytes.fromhex(p[2])[::-1]))
        elif system == "Darwin":
            r = _run(["route", "-n", "get", "default"], check=False)
            for line in r.stdout.splitlines():
                if line.strip().startswith("gateway:"):
                    out.add(line.split(":", 1)[1].strip())
        elif system == "Windows":
            r = _run(["route", "print", "-4", "0.0.0.0"], check=False)
            for line in r.stdout.splitlines():
                p = line.split()
                if len(p) >= 3 and p[0] == "0.0.0.0" and p[1] == "0.0.0.0":
                    out.add(p[2])
            r = _run(["powershell", "-NoProfile", "-Command",
                      "(Get-DnsClientServerAddress).ServerAddresses -join ' '"], check=False)
            out.update(r.stdout.split())
        if os.path.exists("/etc/resolv.conf"):
            with open("/etc/resolv.conf") as f:
                out.update(l.split()[1] for l in f if l.startswith("nameserver") and len(l.split()) > 1)
    except Exception:
        pass
    good = set()
    for ip in out:
        try:
            good.add(str(ipaddress.ip_address(ip.split("%")[0])))
        except ValueError:
            pass
    return good
