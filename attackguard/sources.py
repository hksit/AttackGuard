"""Log sources: plain log files (all OSes), Windows Event Log (wevtutil) and macOS unified log (`log show`).
Each source remembers how far it has read, so repeated runs only look at new entries."""
from __future__ import annotations

import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from .parsers import PARSERS, WIN_EVENT_IDS, windows_xml_to_event


class FileSource:
    quick = True  # cheap enough to read every few seconds

    def __init__(self, name, path, parser, store, from_start=True):
        self.name, self.path, self.store = name, path, store
        self.parse = PARSERS[parser]
        self.from_start = from_start

    def read(self):
        try:
            st = os.stat(self.path)
        except OSError as e:
            return [], f"cannot read {self.path}: {e.strerror}"
        inode, pos = self.store.get_offset(self.path)
        if inode is None and not self.from_start:
            pos = st.st_size
        elif inode != st.st_ino or st.st_size < pos:  # log was rotated / truncated
            pos = 0
        events = []
        with open(self.path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(pos)
            while True:
                line = f.readline()
                if not line or not line.endswith("\n"):
                    break  # stop before a half-written last line
                pos = f.tell()
                ev = self.parse(line, self.name)
                if ev:
                    events.append(ev)
        self.store.set_offset(self.path, st.st_ino, pos)
        return events, None


class WindowsEventSource:
    """Reads the Windows Security log with the built-in wevtutil tool. Needs an Administrator shell."""
    quick = True

    def __init__(self, name, store, lookback_hours=24, channel="Security"):
        self.name, self.store, self.channel = name, store, channel
        self.lookback_ms = int(lookback_hours * 3600 * 1000)
        self.key = f"winevent:{channel}"

    def read(self):
        if sys.platform != "win32":
            return [], "windows_eventlog source only works on Windows"
        _, last_id = self.store.get_offset(self.key)
        ids = " or ".join(f"EventID={i}" for i in WIN_EVENT_IDS)
        cond = f"EventRecordID > {last_id}" if last_id else f"TimeCreated[timediff(@SystemTime) <= {self.lookback_ms}]"
        query = f"*[System[({ids}) and {cond}]]"
        try:
            r = subprocess.run(["wevtutil", "qe", self.channel, f"/q:{query}", "/f:xml", "/c:20000"],
                               capture_output=True, text=True, timeout=120, encoding="utf-8", errors="replace")
        except (OSError, subprocess.TimeoutExpired) as e:
            return [], f"wevtutil failed: {e}"
        if r.returncode != 0:
            return [], f"wevtutil failed (run as Administrator?): {r.stderr.strip()[:200]}"
        if not r.stdout.strip():
            return [], None
        root = ET.fromstring(f"<root>{r.stdout}</root>")
        ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
        events, max_id = [], last_id
        for e in root:
            rid = int(e.find(f"{ns}System/{ns}EventRecordID").text)
            max_id = max(max_id, rid)
            ev = windows_xml_to_event(e, self.name)
            if ev:
                events.append(ev)
        self.store.set_offset(self.key, 0, max_id)
        events.sort(key=lambda x: x["ts"])
        return events, None


class MacUnifiedLogSource:
    """Reads sshd, sudo and Application Firewall messages from the macOS unified log (`log show`)."""
    quick = False  # `log show` is slow: only once per cycle

    PREDICATE = ('process == "sshd" OR process == "sshd-session" OR process == "sudo" '
                 'OR process == "socketfilterfw" OR process == "useradd" OR process == "dscl"')

    def __init__(self, name, store, lookback_hours=24):
        self.name, self.store = name, store
        self.lookback = int(lookback_hours * 3600)
        self.key = "macos:unified"
        self.parse = PARSERS["macos_unified"]

    def read(self):
        if sys.platform != "darwin":
            return [], "macos_unified source only works on macOS"
        _, last_ms = self.store.get_offset(self.key)
        now = datetime.now(timezone.utc)
        secs = self.lookback if not last_ms else max(60, int(now.timestamp() - last_ms / 1000) + 60)
        try:
            r = subprocess.run(["log", "show", "--style", "syslog", "--info", "--last", f"{secs}s",
                                "--predicate", self.PREDICATE], capture_output=True, text=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as e:
            return [], f"log show failed: {e}"
        events, newest = [], last_ms
        for line in r.stdout.splitlines():
            ev = self.parse(line + "\n", self.name)
            if not ev:
                continue
            ms = int(ev["ts"].timestamp() * 1000)
            if last_ms and ms <= last_ms:
                continue  # already processed in an earlier run
            newest = max(newest, ms)
            events.append(ev)
        self.store.set_offset(self.key, 0, newest or int(now.timestamp() * 1000))
        return events, None


def build_sources(cfg, store, from_start=True):
    out = []
    for s in cfg.get("sources", []):
        if not s.get("enabled", True):
            continue
        t = s["type"]
        if t == "windows_eventlog":
            out.append(WindowsEventSource(s["name"], store, s.get("lookback_hours", 24)))
        elif t == "macos_unified":
            out.append(MacUnifiedLogSource(s["name"], store, s.get("lookback_hours", 24)))
        else:
            out.append(FileSource(s["name"], os.path.expandvars(s["path"]), t, store, from_start))
    return out
