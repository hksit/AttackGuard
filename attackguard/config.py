"""Configuration: defaults per operating system, loading and threat-list handling."""
from __future__ import annotations

import json
import os
import sys

COMMON = {
    "database": "attackguard.db",
    "allowlist": ["127.0.0.0/8", "::1/128"],
    "threat_ip_file": "",
    "detection": {
        "bruteforce_failures": 5, "bruteforce_window_seconds": 300, "spray_distinct_users": 5,
        "portscan_distinct_ports": 10, "portscan_window_seconds": 120,
        "web_attack_hits_for_high": 5, "web_404_burst": 30,
        "alert_cooldown_seconds": 900, "work_hours_utc": None,
    },
    "alerts": {
        "min_severity_to_send": "high",
        "jsonl_file": "alerts.jsonl",
        "email": {"enabled": False, "smtp_host": "smtp.example.com", "smtp_port": 587, "starttls": True,
                  "username": "", "password_env": "ATTACKGUARD_SMTP_PASSWORD",
                  "from": "attackguard@example.com", "to": ["admin@example.com"]},
        "webhook": {"enabled": False, "url_env": "ATTACKGUARD_WEBHOOK_URL"},
    },
    "response": {"mode": "suggest", "min_severity": "high", "firewall": "auto",
                 "allow_blocking_private_ips": False, "blocklist_file": "blocklist-commands.txt"},
    "dashboard": {"host": "127.0.0.1", "port": 8088, "with_service": True, "require_login": True},
    "hardening": {"interval_hours": 24},
    # AttackGuard Console (central dashboard). Join with: attackguard agent enroll <token>
    # apply_shared_blocks: auto = apply console blocks to this firewall, suggest = only write the commands, off
    "console": {"apply_shared_blocks": "auto", "send_hardening": True},
    "watch_interval_seconds": 30,
}


def default_config(platform=None):
    platform = platform or sys.platform
    cfg = json.loads(json.dumps(COMMON))
    if platform == "win32":
        cfg["sources"] = [
            {"name": "windows-security", "type": "windows_eventlog", "lookback_hours": 24},
            {"name": "windows-firewall", "type": "firewall",
             "path": r"%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log"},
            {"name": "iis", "type": "web_access", "enabled": False,
             "path": r"C:\inetpub\logs\LogFiles\W3SVC1\u_ex.log"},
        ]
        cfg["file_integrity"] = {"paths": [r"C:\Windows\System32\drivers\etc\hosts", r"C:\inetpub\wwwroot"],
                                 "exclude": []}
    elif platform == "darwin":
        cfg["sources"] = [
            {"name": "macos", "type": "macos_unified", "lookback_hours": 24},
            {"name": "web", "type": "web_access", "enabled": False, "path": "/usr/local/var/log/nginx/access.log"},
        ]
        cfg["file_integrity"] = {"paths": ["/etc/hosts", "/etc/sudoers", "/etc/ssh/sshd_config",
                                           "/Library/LaunchDaemons", "/Library/LaunchAgents"], "exclude": []}
    else:
        auth = "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "/var/log/secure"
        fw = "/var/log/ufw.log" if os.path.exists("/var/log/ufw.log") else "/var/log/kern.log"
        cfg["sources"] = [
            {"name": "auth", "type": "linux_auth", "path": auth},
            {"name": "firewall", "type": "firewall", "path": fw},
            {"name": "nginx", "type": "web_access", "path": "/var/log/nginx/access.log"},
            {"name": "apache", "type": "web_access", "enabled": False, "path": "/var/log/apache2/access.log"},
        ]
        cfg["file_integrity"] = {"paths": ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers",
                                           "/etc/sudoers.d", "/etc/ssh/sshd_config", "/etc/crontab", "/etc/cron.d",
                                           "/etc/systemd/system", "/root/.ssh", "/var/www"],
                                 "exclude": ["/cache/", ".log"]}
    return cfg


def _merge(base, over):
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def system_paths(platform=None):
    """Where the installers put things: (config file, data folder)."""
    platform = platform or sys.platform
    if platform == "win32":
        base = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "AttackGuard")
        return os.path.join(base, "attackguard.json"), base
    if platform == "darwin":
        base = "/Library/Application Support/AttackGuard"
        return os.path.join(base, "attackguard.json"), base
    return "/etc/attackguard/attackguard.json", "/var/lib/attackguard"


def find_config():
    """ATTACKGUARD_CONFIG, else ./attackguard.json, else the installed system config."""
    env = os.environ.get("ATTACKGUARD_CONFIG")
    if env:
        return env
    if os.path.exists("attackguard.json"):
        return "attackguard.json"
    sys_cfg, _ = system_paths()
    return sys_cfg if os.path.exists(sys_cfg) else "attackguard.json"


def load(path):
    cfg = default_config()
    base = os.getcwd()
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            _merge(cfg, json.load(f))
        base = os.path.dirname(os.path.abspath(path))
    base = cfg.get("data_dir") or base
    # relative file names live in the data folder (or next to the config file)
    for holder, key in ((cfg, "database"), (cfg, "threat_ip_file"), (cfg["alerts"], "jsonl_file"),
                        (cfg["response"], "blocklist_file")):
        v = holder.get(key)
        if v and not os.path.isabs(v):
            holder[key] = os.path.join(base, v)
    ips = []
    tif = cfg.get("threat_ip_file")
    if tif and os.path.exists(tif):
        with open(tif, encoding="utf-8") as f:
            ips = [l.split("#")[0].strip() for l in f if l.split("#")[0].strip()]
    cfg["_threat_ips"] = ips
    return cfg
