"""AttackGuard command line.

    python -m attackguard init        write a config file for this OS
    python -m attackguard scan        read logs once, report attacks
    python -m attackguard watch       keep watching logs (run as a service)
    python -m attackguard baseline    record the current state of important files
    python -m attackguard audit       check this machine for weak security settings
    python -m attackguard dashboard   open the local web dashboard
    python -m attackguard demo        run against the bundled sample attack logs
    python -m attackguard bots        show or switch the automatic defence against bots
    python -m attackguard unblock     remove firewall blocks AttackGuard added (one IP or --all)
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time

from . import __version__, audit, fim
from .bots import BotGuard
from .config import default_config, find_config, load, system_paths
from .detectors import Engine
from .notify import Notifier
from .respond import Responder, unblock
from .sources import build_sources
from .store import Store

HERE = os.path.dirname(os.path.abspath(__file__))
# when built as a standalone app (PyInstaller), bundled files live in sys._MEIPASS
BUNDLE = getattr(sys, "_MEIPASS", os.path.dirname(HERE))


def data_dir(cfg):
    return cfg.get("data_dir") or os.path.dirname(os.path.abspath(cfg["database"]))


def dashboard_token(cfg):
    from .dashboard import get_token
    return get_token(data_dir(cfg)) if cfg.get("dashboard", {}).get("require_login", True) else None


def run_hardening(cfg, quiet=True):
    """Run the ASD checks, save JSON + HTML in the data folder; return (report, weakened checks)."""
    from .harden import assess
    from .harden.report import html_report
    rep = assess().to_dict()
    d = data_dir(cfg)
    os.makedirs(d, exist_ok=True)
    latest = os.path.join(d, "hardening-latest.json")
    weakened = []
    if os.path.exists(latest):
        with open(latest, encoding="utf-8") as f:
            old = {c["id"]: c["status"] for c in json.load(f).get("checks", [])}
        weakened = [c for c in rep["checks"] if old.get(c["id"]) == "PASS" and c["status"] in ("FAIL", "WARN")]
    with open(latest, "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=1)
    with open(os.path.join(d, "hardening-report.html"), "w", encoding="utf-8") as f:
        f.write(html_report(rep))
    return rep, weakened


class Runner:
    def __init__(self, cfg, quiet=False):
        self.cfg = cfg
        self.store = Store(cfg["database"])
        self.engine = Engine(cfg)
        self.notify = Notifier(cfg)
        self.notify.quiet = quiet
        self.respond = Responder(cfg, self.store)
        self.sources = build_sources(cfg, self.store)
        self.bots = BotGuard(cfg, self.store, self.engine, self.respond)
        self.bots.quiet = quiet
        self.warned = set()
        self.count = 0

    def handle(self, a):
        self.store.add_alert(a)
        self.notify.send(a)
        self.count += 1
        if self.bots.wants(a):
            self.bots.ban(a)
            return
        note = self.respond.handle(a)
        if note and not self.notify.quiet:
            print(f"    -> protect: {note}")

    def _hardening(self):
        hours = (self.cfg.get("hardening") or {}).get("interval_hours", 24)
        if not hours or time.time() - getattr(self, "_last_harden", 0) < hours * 3600 or not self.cfg.get("_service"):
            return
        self._last_harden = time.time()
        from datetime import datetime, timezone
        try:
            rep, weakened = run_hardening(self.cfg)
        except Exception as e:
            print(f"[attackguard] hardening scan failed: {e}", file=sys.stderr)
            return
        for c in weakened:  # a setting that was secure is not any more: possible tampering
            self.handle({"ts": datetime.now(timezone.utc), "rule": "hardening_drift",
                         "severity": "high" if c["strategy"] != "os_hardening" else "medium", "ip": None, "user": None,
                         "title": f"Security setting weakened: {c['title']}", "detail": f"Now {c['status']}: {c['evidence']}",
                         "mitre": "T1562 Impair Defenses", "source": "hardening", "evidence": c["id"]})

    def read_logs(self, quick=False):
        events = []
        for s in self.sources:
            if quick and not s.quick:
                continue
            evs, err = s.read()
            if err and err not in self.warned:
                print(f"[attackguard] {s.name}: {err}", file=sys.stderr)
                self.warned.add(err)
            events.extend(evs)
        events.sort(key=lambda e: e["ts"])
        for ev in events:
            for a in self.engine.process(ev) + self.bots.process(ev):
                self.handle(a)
        for a in self.bots.tick():
            self.handle(a)
        return len(events)

    def wait(self, seconds):
        """Sleep until the next full cycle. With automatic bot defence on, keep reading the logs every few
        seconds meanwhile, because bots are fast."""
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            time.sleep(min(left, max(1, self.bots.c["react_seconds"])) if self.bots.active else left)
            if self.bots.active and end - time.monotonic() > 1:
                self.read_logs(quick=True)

    def cycle(self):
        count = self.read_logs()
        self._hardening()
        fi = self.cfg.get("file_integrity") or {}
        if fi.get("paths") and self.store.fim_all():
            for a in fim.check(self.store, fi["paths"], fi.get("exclude", [])):
                self.handle(a)
        return count


def cmd_init(args):
    cfg = default_config()
    path = args.config
    if args.system:  # used by the installers
        path, data = system_paths()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.makedirs(data, exist_ok=True)
        cfg["data_dir"] = data
    if os.path.exists(path) and not args.force:
        print(f"{path} already exists, keeping it (use --force to overwrite)")
        return
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    if os.name != "nt":
        os.chmod(path, 0o600)  # may hold SMTP/webhook settings
    print(f"Wrote {path} for {sys.platform}. Edit 'sources' and 'alerts', then run: "
          f"attackguard baseline && attackguard scan")


def cmd_unblock(args):
    if not args.all and not args.ip:
        sys.exit("give an IP address, or --all")
    cfg = load(args.config)
    res = unblock(Store(cfg["database"]), cfg, None if args.all else set(args.ip))
    for ip, ok, msg in res:
        print(f"{'OK  ' if ok else 'FAIL'} {ip}: {msg}")
    if not res:
        print("No blocks recorded.")
    if any(not ok for _, ok, _ in res):
        sys.exit(1)


def cmd_bots(args):
    from . import bots
    if args.mode:
        if not os.path.exists(args.config):
            sys.exit(f"No settings file {args.config}. Create one with: attackguard init")
        try:
            bots.set_mode(args.config, args.mode)
        except PermissionError:
            sys.exit("Permission denied: run as Administrator (Windows) or with sudo (Linux/macOS).")
        print({"auto": "Bot defence: AUTO. Bots are banned on this computer's firewall, for a limited time.\n"
                       "First add your own office, VPN and monitoring addresses to 'allowlist' in the settings file.",
               "suggest": "Bot defence: SUGGEST. Bots are reported, nothing is blocked.",
               "off": "Bot defence: OFF.",
               "inherit": "Bot defence: same as response.mode."}[args.mode])
        restart = {"win32": "Restart-Service AttackGuard",
                   "darwin": "sudo launchctl kickstart -k system/com.attackguard.agent"}.get(
                       sys.platform, "sudo systemctl restart attackguard")
        print(f"Restart the service to use it: {restart}")
        return
    cfg = load(args.config)
    s = bots.summary(Store(cfg["database"]))
    active = [b for b in s["bans"] if b["active"]]
    print(f"Bot defence mode (running service): {s['mode']}")
    print("Bot attacks in the last 7 days: " + (", ".join(f"{k[4:].replace('_', ' ')} {n}" for k, n in s["week"].items())
                                               or "none"))
    print(f"Banned now: {len(active)}")
    for b in active:
        print(f"  {b['ip']:40} until {b['expires'][:16].replace('T', ' ')} UTC  offence {b['strikes']}  "
              f"{b['rule'].replace('_', ' ')}")


def cmd_scan(args):
    r = Runner(load(args.config))
    n = r.cycle()
    print(f"\nRead {n} security events, raised {r.count} alerts. Dashboard: attackguard open")


def cmd_watch(args):
    cfg = load(args.config)
    cfg["_service"] = True
    r = Runner(cfg)
    every = args.interval or cfg.get("watch_interval_seconds", 30)
    print(f"AttackGuard {__version__} watching {len(r.sources)} sources every {every}s (Ctrl+C to stop)")
    d = cfg.get("dashboard", {})
    if d.get("with_service", True) and not args.no_dashboard:
        from .dashboard import serve
        try:  # the dashboard gets its own database connection
            serve(Store(cfg["database"]), d.get("host", "127.0.0.1"), d.get("port", 8088), background=True,
                  token=dashboard_token(cfg), data_dir=data_dir(cfg))
        except OSError as e:
            print(f"[attackguard] dashboard not started: {e}", file=sys.stderr)
    try:
        while True:
            r.cycle()
            r.wait(every)
    except KeyboardInterrupt:
        print("stopped")


def cmd_baseline(args):
    cfg = load(args.config)
    fi = cfg.get("file_integrity") or {}
    n = fim.baseline(Store(cfg["database"]), fi.get("paths", []), fi.get("exclude", []))
    print(f"Baseline saved for {n} files. Changes to these files will now raise alerts.")


def cmd_audit(args):
    res = audit.run()
    icons = {"PASS": "OK  ", "WARN": "WARN", "FAIL": "FAIL", "INFO": "INFO"}
    for st, name, advice in res:
        print(f"[{icons[st]}] {name}: {advice}")
    bad = sum(1 for r in res if r[0] in ("FAIL", "WARN"))
    print(f"\n{bad} item(s) to fix." + (" Some checks need admin/root rights." if os.name != "nt" and os.geteuid() != 0 else ""))


def cmd_dashboard(args):
    from .dashboard import serve
    cfg = load(args.config)
    d = cfg.get("dashboard", {})
    token = dashboard_token(cfg)
    port = args.port or d.get("port", 8088)
    if args.open:
        _open_url(f"http://{d.get('host', '127.0.0.1')}:{port}/" + (f"?token={token}" if token else ""))
    serve(Store(cfg["database"]), d.get("host", "127.0.0.1"), port, token=token, data_dir=data_dir(cfg))


def _open_url(url):
    """Open the browser as the real (non-elevated) user."""
    import subprocess
    print(f"Dashboard: {url}")
    try:
        if os.name == "nt":
            subprocess.Popen(["explorer.exe", url])  # explorer opens it un-elevated
        elif os.environ.get("SUDO_USER"):
            opener = "open" if sys.platform == "darwin" else "xdg-open"
            subprocess.Popen(["sudo", "-u", os.environ["SUDO_USER"], opener, url],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            import webbrowser
            webbrowser.open(url)
    except Exception:
        pass


def cmd_open(args):
    """Open the dashboard served by the background service (needs admin/root to read the access token)."""
    cfg = load(args.config)
    d = cfg.get("dashboard", {})
    try:
        token = dashboard_token(cfg)
    except PermissionError:
        sys.exit("Permission denied: run as Administrator (Windows) or with sudo (Linux/macOS).")
    _open_url(f"http://{d.get('host', '127.0.0.1')}:{d.get('port', 8088)}/" + (f"?token={token}" if token else ""))


def load_facts(path):
    """Read a saved settings collection. Windows PowerShell 5.1 '>' writes UTF-16, newer shells UTF-8."""
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig")
    return json.loads(text)


def cmd_harden(args):
    from .harden import fix as fixmod
    from .harden.report import text
    cfg = load(args.config)
    d = data_dir(cfg)
    if args.list_fixes:
        for k, (plat, risk, desc, _) in fixmod.available().items():
            print(f"  {k:16} {risk:9} {desc}")
        return
    if args.undo is not None:
        fixmod.undo(d, args.undo or None)
        return
    if args.fix:
        ids = [x.strip() for x in args.fix.split(",") if x.strip()]
        avail = fixmod.available()
        chosen = [k for k, v in avail.items() if v[1] == "safe"] if ids == ["safe"] else ids
        print("AttackGuard will change these settings (old values are saved for --undo):")
        for i in chosen:
            print(f"  {i:16} {avail.get(i, ('', '?', 'unknown id'))[1]:9} {avail.get(i, ('', '', 'unknown id'))[2]}")
        if not args.yes and input("Continue? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Nothing changed.")
            return
        try:
            fixmod.apply(chosen, d)
        except fixmod.FixError as e:
            sys.exit(str(e))
        print("Done. Some changes need a restart. Re-run 'attackguard harden' to see the new score.")
        return
    if args.facts:  # evaluate facts collected on another machine (e.g. windows_collect.ps1 output)
        from .harden import linux, macos, windows
        facts = load_facts(args.facts)
        mod = {"windows": windows, "linux": linux, "macos": macos}[args.platform]
        rep = mod.evaluate(facts).to_dict()
    else:
        try:
            rep, _ = run_hardening(cfg)
        except RuntimeError as e:
            sys.exit(f"attackguard harden: {e}")
    if args.json:
        print(json.dumps(rep, indent=1))
    else:
        print(text(rep))
    if args.html:
        from .harden.report import html_report
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(html_report(rep))
        print(f"\nHTML report: {os.path.abspath(args.html)}")
    elif not args.facts:
        print(f"\nHTML report: {os.path.join(d, 'hardening-report.html')}")


def cmd_demo(args):
    samples = os.path.join(BUNDLE, "samples")
    work = args.out or tempfile.mkdtemp(prefix="attackguard-demo-")
    os.makedirs(work, exist_ok=True)
    cfg = default_config("linux")
    cfg["database"] = os.path.join(work, "demo.db")
    cfg["alerts"]["jsonl_file"] = os.path.join(work, "alerts.jsonl")
    cfg["response"]["blocklist_file"] = os.path.join(work, "blocklist-commands.txt")
    cfg["response"]["firewall"] = "ufw"
    cfg["threat_ip_file"] = ""
    cfg["_threat_ips"] = ["45.155.205.233"]
    cfg["sources"] = [
        {"name": "linux-auth", "type": "linux_auth", "path": os.path.join(samples, "auth.log")},
        {"name": "ufw", "type": "firewall", "path": os.path.join(samples, "ufw.log")},
        {"name": "nginx", "type": "web_access", "path": os.path.join(samples, "nginx_access.log")},
        {"name": "windows", "type": "windows_csv", "path": os.path.join(samples, "windows_security.csv")},
        {"name": "win-firewall", "type": "firewall", "path": os.path.join(samples, "pfirewall.log")},
        {"name": "macos", "type": "macos_unified", "path": os.path.join(samples, "macos_unified.log")},
    ]
    webroot = os.path.join(work, "www")
    os.makedirs(webroot, exist_ok=True)
    with open(os.path.join(webroot, "index.php"), "w") as f:
        f.write("<?php echo 'hello'; ?>\n")
    cfg["file_integrity"] = {"paths": [webroot], "exclude": []}
    fim.baseline(Store(cfg["database"]), [webroot])
    shutil.copy(os.path.join(samples, "shell.php.txt"), os.path.join(webroot, "shell.php"))  # simulated web shell
    r = Runner(cfg)
    # macOS sample is a plain file, so read it with the file reader
    from .sources import FileSource
    r.sources = [FileSource(s["name"], s["path"], s["type"], r.store) for s in cfg["sources"]]
    n = r.cycle()
    print(f"\nDemo: read {n} events from sample logs, raised {r.count} alerts.")
    prog = "attackguard" if getattr(sys, "frozen", False) else "python -m attackguard"
    print(f"Results in {work}. See the dashboard with:\n  {prog} dashboard --db {cfg['database']}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="attackguard", description="Detect and track attacks on your own systems.")
    p.add_argument("-c", "--config", default=None, help="config file (default: ./attackguard.json, "
                   "else the installed system config)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init"); s.add_argument("--force", action="store_true")
    s.add_argument("--system", action="store_true", help="write the system-wide config (installers use this)")
    s.set_defaults(fn=cmd_init)
    s = sub.add_parser("unblock"); s.add_argument("ip", nargs="*"); s.add_argument("--all", action="store_true")
    s.set_defaults(fn=cmd_unblock)
    s = sub.add_parser("bots", help="show the bot defence, or switch it: auto, suggest, off, inherit")
    s.add_argument("mode", nargs="?", choices=["auto", "suggest", "off", "inherit"])
    s.set_defaults(fn=cmd_bots)
    sub.add_parser("scan").set_defaults(fn=cmd_scan)
    s = sub.add_parser("watch"); s.add_argument("--interval", type=int)
    s.add_argument("--no-dashboard", action="store_true", help="do not serve the dashboard from this process")
    s.set_defaults(fn=cmd_watch)
    sub.add_parser("baseline").set_defaults(fn=cmd_baseline)
    sub.add_parser("audit").set_defaults(fn=cmd_audit)
    s = sub.add_parser("dashboard"); s.add_argument("--port", type=int); s.add_argument("--db")
    s.add_argument("--open", action="store_true", help="open it in the web browser")
    s.set_defaults(fn=cmd_dashboard)
    s = sub.add_parser("demo"); s.add_argument("--out"); s.set_defaults(fn=cmd_demo)
    sub.add_parser("open", help="open the dashboard of the background service").set_defaults(fn=cmd_open)
    s = sub.add_parser("harden", help="ASD Essential Eight + hardening check (and optional fixes)")
    s.add_argument("--html", help="also write the HTML report to this file")
    s.add_argument("--json", action="store_true", help="print JSON instead of text")
    s.add_argument("--fix", help="apply automatic fixes: comma-separated ids, or 'safe'")
    s.add_argument("--undo", nargs="?", const="", help="undo fixes (all, or one id)")
    s.add_argument("--list-fixes", action="store_true")
    s.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    s.add_argument("--facts", help="evaluate a facts JSON file instead of this machine")
    s.add_argument("--platform", default="windows", choices=["windows", "linux", "macos"])
    s.set_defaults(fn=cmd_harden)
    args = p.parse_args(argv)
    if args.config is None:
        args.config = "attackguard.json" if args.cmd == "init" else find_config()
    if getattr(args, "db", None):
        from .dashboard import serve
        cfg = load(args.config)
        return serve(Store(args.db), cfg["dashboard"]["host"], args.port or cfg["dashboard"]["port"],
                     open_browser=args.open, data_dir=os.path.dirname(os.path.abspath(args.db)))
    args.fn(args)


if __name__ == "__main__":
    main()
