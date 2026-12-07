"""File integrity monitoring: detect changes to important files (configs, binaries, web roots)."""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone

MAX_FILES = 20000


def _hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def walk(paths, exclude=()):
    n = 0
    for root in paths:
        if os.path.isfile(root):
            yield root
            continue
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if not any(e in os.path.join(d, x) for e in exclude)]
            for name in files:
                p = os.path.join(d, name)
                if any(e in p for e in exclude) or os.path.islink(p):
                    continue
                n += 1
                if n > MAX_FILES:
                    return
                yield p


def snapshot(path):
    st = os.stat(path)
    return {"path": path, "sha256": _hash(path), "size": st.st_size, "mode": st.st_mode, "mtime": st.st_mtime}


def baseline(store, paths, exclude=()):
    count = 0
    for p in walk(paths, exclude):
        try:
            store.fim_set(snapshot(p))
            count += 1
        except OSError:
            pass
    store.commit()
    return count


WEB_EXT = (".php", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cgi", ".pl")


def check(store, paths, exclude=(), update=True):
    """Compare files against the baseline; return alerts. Updates the baseline so each change alerts once."""
    now = datetime.now(timezone.utc)
    base = store.fim_all()
    seen = set()
    alerts = []

    def mk(sev, title, detail, path, mitre):
        return {"ts": now, "rule": "file_integrity", "severity": sev, "ip": None, "user": None,
                "title": title, "detail": detail, "mitre": mitre, "source": "fim", "evidence": path}

    for p in walk(paths, exclude):
        seen.add(p)
        try:
            cur = snapshot(p)
        except OSError:
            continue
        old = base.get(p)
        if old is None:
            sev = "high" if p.lower().endswith(WEB_EXT) else "medium"
            hint = " New script in a web folder can be a web shell." if sev == "high" else ""
            alerts.append(mk(sev, f"New file: {p}", f"File appeared since the baseline.{hint}", p, "T1505.003"))
        elif old["sha256"] != cur["sha256"]:
            alerts.append(mk("high", f"File modified: {p}",
                             f"Content changed (size {old['size']} -> {cur['size']}).", p, "T1565"))
        elif old["mode"] != cur["mode"]:
            alerts.append(mk("medium", f"Permissions changed: {p}",
                             f"Mode {oct(old['mode'])} -> {oct(cur['mode'])}.", p, "T1222"))
        else:
            continue
        if update:
            store.fim_set(cur)
    for p in set(base) - seen:
        alerts.append(mk("high", f"File deleted: {p}", "File in the baseline is gone.", p, "T1485 / T1070"))
        if update:
            store.fim_delete(p)
    store.commit()
    return alerts
