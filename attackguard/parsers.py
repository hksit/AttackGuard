"""Log parsers. Each parser turns one log line into a normalized event dict, or None.

Event fields:
    ts      datetime (UTC, timezone-aware)
    source  name of the log source from the config
    kind    login_fail | login_ok | invalid_user | priv_change | sudo | fw_drop | http
    ip      remote IP address (may be None)
    user    account name (may be None)
    extra   dict of kind-specific fields (port, path, status, agent, ...)
    raw     the original line
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone, timedelta

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _now():
    return datetime.now(timezone.utc)


def parse_syslog_time(text: str):
    """Parse 'Dec  7 09:10:01' (no year) or an ISO-8601 stamp at the start of a line."""
    text = text.strip()
    m = re.match(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)", text)
    if m:
        s = m.group(1).replace("Z", "+00:00").replace(" ", "T", 1)
        s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # Windows uses 7 fractional digits
        s = re.sub(r"\.(\d{1,5})(?=[+-]|$)", lambda m: "." + m.group(1).ljust(6, "0"), s)  # Python 3.9/3.10
        s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)  # +0000 -> +00:00 for Python < 3.11
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            return None
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    m = re.match(r"([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})", text)
    if m and m.group(1) in MONTHS:
        now = _now()
        dt = datetime(now.year, MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)),
                      int(m.group(4)), int(m.group(5)), tzinfo=timezone.utc)
        if dt - now > timedelta(days=1):  # log from last year (e.g. Dec read in Jan)
            dt = dt.replace(year=now.year - 1)
        return dt
    return None


def _ev(ts, source, kind, ip=None, user=None, raw="", **extra):
    return {"ts": ts or _now(), "source": source, "kind": kind, "ip": ip,
            "user": user, "extra": extra, "raw": raw.rstrip("\n")}


# ---------------------------------------------------------------- Linux auth
_SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from ([0-9a-fA-F.:]+)")
_SSH_OK = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from ([0-9a-fA-F.:]+)")
_SSH_INVALID = re.compile(r"Invalid user (\S*) from ([0-9a-fA-F.:]+)")
_PAM_FAIL = re.compile(r"authentication failure;.*rhost=([0-9a-fA-F.:]+)(?:\s+user=(\S+))?")
_USERADD = re.compile(r"useradd\[\d+\]: new user: name=([^,\s]+)")
_GROUPADD = re.compile(r"usermod\[\d+\]: add '([^']+)' to (?:shadow )?group '(sudo|wheel|admin|root|adm)'")
_SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) : .*COMMAND=(.*)$")
_SUDO_FAIL = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) : .*(?:incorrect password attempts|NOT in sudoers)")


def parse_linux_auth(line: str, source: str):
    ts = parse_syslog_time(line)
    if (m := _SSH_FAIL.search(line)):
        return _ev(ts, source, "login_fail", m.group(2), m.group(1), line, service="ssh")
    if (m := _SSH_OK.search(line)):
        return _ev(ts, source, "login_ok", m.group(2), m.group(1), line, service="ssh")
    if (m := _SSH_INVALID.search(line)):
        return _ev(ts, source, "invalid_user", m.group(2), m.group(1), line, service="ssh")
    if "sshd" not in line and (m := _PAM_FAIL.search(line)):
        return _ev(ts, source, "login_fail", m.group(1), m.group(2), line, service="pam")
    if (m := _USERADD.search(line)):
        return _ev(ts, source, "priv_change", None, m.group(1), line, action="new local user created")
    if (m := _GROUPADD.search(line)):
        return _ev(ts, source, "priv_change", None, m.group(1), line,
                   action=f"user added to admin group '{m.group(2)}'")
    if (m := _SUDO_FAIL.search(line)):
        return _ev(ts, source, "sudo_fail", None, m.group(1), line)
    if (m := _SUDO.search(line)):
        return _ev(ts, source, "sudo", None, m.group(1), line, command=m.group(2).strip())
    return None


# ------------------------------------------------------------ Windows events
# Produced by collectors/collect-windows.ps1: CSV with header
# TimeCreated,EventId,User,IP,LogonType,Detail
_WIN_HEADER = None


def parse_windows_csv(line: str, source: str):
    global _WIN_HEADER
    if line.startswith("TimeCreated") or line.startswith('"TimeCreated"'):
        _WIN_HEADER = next(csv.reader(io.StringIO(line)))
        return None
    if not line.strip():
        return None
    row = next(csv.reader(io.StringIO(line)))
    if _WIN_HEADER:
        idx = {h: i for i, h in enumerate(_WIN_HEADER)}
        row = [row[idx[h]] if h in idx and idx[h] < len(row) else ""
               for h in ("TimeCreated", "EventId", "User", "IP", "LogonType", "Detail")]
    return _windows_row(row, source, line)


def _windows_row(row, source, line):
    rec = dict(zip(["TimeCreated", "EventId", "User", "IP", "LogonType", "Detail"], row))
    ts = parse_syslog_time(rec.get("TimeCreated", ""))
    eid = rec.get("EventId", "").strip()
    ip = (rec.get("IP") or "").strip()
    ip = None if ip in ("", "-", "::1", "127.0.0.1") else ip
    user = (rec.get("User") or "").strip() or None
    lt = (rec.get("LogonType") or "").strip()
    service = {"10": "rdp", "3": "network/smb", "2": "console"}.get(lt, f"logon-type-{lt}" if lt else "windows")
    if eid == "4625":
        return _ev(ts, source, "login_fail", ip, user, line, service=service)
    if eid == "4624" and lt in ("3", "10") and not (user or "").endswith("$"):
        return _ev(ts, source, "login_ok", ip, user, line, service=service)
    if eid == "4720":
        return _ev(ts, source, "priv_change", None, user, line, action="new local user created")
    if eid in ("4728", "4732", "4756"):
        return _ev(ts, source, "priv_change", None, user, line,
                   action=f"user added to security group ({rec.get('Detail', '').strip() or eid})")
    if eid == "1102":
        return _ev(ts, source, "priv_change", None, user, line, action="Security audit log was CLEARED")
    return None


# ------------------------------------------------------------------ Firewall
_IPT = re.compile(r"SRC=([0-9a-fA-F.:]+) DST=([0-9a-fA-F.:]+).*?PROTO=(\w+)(?:.*?DPT=(\d+))?")
_MACFW = re.compile(r"Deny (\S+) (?:connecting from|data in from) ([0-9a-fA-F.:]+?):(\d+)(?: to port (\d+))?(?: proto=(\d+))?")
_WINFW = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (DROP|ALLOW) (\w+) (\S+) (\S+) (\S+) (\S+)")


def parse_firewall(line: str, source: str):
    """UFW / iptables / firewalld kernel log lines, Windows Firewall pfirewall.log lines,
    or macOS Application Firewall (socketfilterfw) lines."""
    if (m := _MACFW.search(line)):
        ts = parse_syslog_time(line)
        port = int(m.group(4)) if m.group(4) else None
        return _ev(ts, source, "fw_drop", m.group(2), None, line, proto=m.group(1), port=port, dst=None)
    if (m := _WINFW.match(line)):
        if m.group(2) != "DROP":
            return None
        ts = parse_syslog_time(m.group(1))
        port = int(m.group(7)) if m.group(7).isdigit() else None
        return _ev(ts, source, "fw_drop", m.group(4), None, line, proto=m.group(3), port=port, dst=m.group(5))
    if ("BLOCK" in line or "DROP" in line or "REJECT" in line) and (m := _IPT.search(line)):
        ts = parse_syslog_time(line)
        port = int(m.group(4)) if m.group(4) else None
        return _ev(ts, source, "fw_drop", m.group(1), None, line, proto=m.group(3), port=port, dst=m.group(2))
    return None


# ---------------------------------------------------------------- Web access
_WEB = re.compile(
    r'^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+)(?: [^"]*)?" (\d{3}) \S+(?: "([^"]*)" "([^"]*)")?')


def parse_web_access(line: str, source: str):
    """nginx / Apache 'combined' or 'common' log format."""
    m = _WEB.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group(3), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        ts = None
    user = m.group(2) if m.group(2) != "-" else None
    return _ev(ts, source, "http", m.group(1), user, line, method=m.group(4), path=m.group(5),
               status=int(m.group(6)), agent=m.group(8) or "")


# --------------------------------------------------- Windows Event Log (XML)
WIN_EVENT_IDS = (4624, 4625, 4720, 4728, 4732, 4756, 1102)


def windows_xml_to_event(xml_event, source: str):
    """Turn one <Event> element (from wevtutil /f:xml) into a normalized event."""
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    sysn = xml_event.find("e:System", ns)
    eid = sysn.findtext("e:EventID", default="", namespaces=ns).strip()
    tc = sysn.find("e:TimeCreated", ns)
    ts = parse_syslog_time(tc.get("SystemTime", "")) if tc is not None else None
    data = {d.get("Name"): (d.text or "") for d in xml_event.iter("{%s}Data" % ns["e"])}
    user = data.get("TargetUserName") or data.get("MemberName") or data.get("SubjectUserName") or ""
    if eid in ("4728", "4732", "4756"):
        user = data.get("MemberName") or data.get("MemberSid") or user
        detail = data.get("TargetUserName", "")
    else:
        detail = ""
    ip = data.get("IpAddress", "")
    host = sysn.findtext("e:Computer", default="", namespaces=ns)
    row = [ts.isoformat() if ts else "", eid, user, ip, data.get("LogonType", ""), detail]
    ev = _windows_row(row, source, ",".join(row) + f" host={host}")
    return ev


PARSERS = {
    "linux_auth": parse_linux_auth,
    "windows_csv": parse_windows_csv,
    "firewall": parse_firewall,
    "web_access": parse_web_access,
    "macos_unified": lambda line, src: parse_linux_auth(line, src) or parse_firewall(line, src),
}
