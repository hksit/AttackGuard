import os
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from attackguard import fim
from attackguard.config import default_config
from attackguard.detectors import Engine
from attackguard.parsers import (parse_firewall, parse_linux_auth, parse_web_access,
                                 windows_xml_to_event, parse_syslog_time)
from attackguard.respond import Responder, block_commands
from attackguard.store import Store

T0 = datetime(2026, 12, 7, 8, 0, tzinfo=timezone.utc)


def ev(kind, ip, user=None, sec=0, **extra):
    return {"ts": T0 + timedelta(seconds=sec), "source": "t", "kind": kind, "ip": ip, "user": user,
            "extra": extra, "raw": ""}


class Parsers(unittest.TestCase):
    def test_ssh(self):
        e = parse_linux_auth("Dec  7 08:10:00 h sshd[1]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2", "a")
        self.assertEqual((e["kind"], e["ip"], e["user"]), ("login_fail", "1.2.3.4", "bob"))

    def test_firewalls(self):
        self.assertEqual(parse_firewall("Dec  7 08:00:00 h kernel: [UFW BLOCK] IN=eth0 SRC=5.6.7.8 DST=1.1.1.1 LEN=1 PROTO=TCP SPT=1 DPT=3389 SYN", "f")["extra"]["port"], 3389)
        self.assertEqual(parse_firewall("2026-12-07 08:25:00 DROP TCP 5.6.7.8 10.0.0.1 5000 445 44 S 0 0 0 - - - RECEIVE", "f")["ip"], "5.6.7.8")
        self.assertIsNone(parse_firewall("2026-12-07 08:25:00 ALLOW TCP 5.6.7.8 10.0.0.1 5000 445 44 S 0 0 0 - - - RECEIVE", "f"))
        m = parse_firewall("2026-12-07 08:36:00.000000+0000  mac socketfilterfw[1]: Deny nc data in from 9.9.9.9:4444 to port 22 proto=6", "f")
        self.assertEqual((m["ip"], m["extra"]["port"]), ("9.9.9.9", 22))

    def test_web(self):
        e = parse_web_access('1.2.3.4 - - [07/Dec/2026:08:00:00 +0000] "GET /x HTTP/1.1" 404 1 "-" "curl"', "w")
        self.assertEqual(e["extra"]["status"], 404)

    def test_windows_xml(self):
        x = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID>'
             '<TimeCreated SystemTime="2026-12-07T08:15:00.1234567Z"/><EventRecordID>9</EventRecordID>'
             '<Computer>SRV1</Computer></System><EventData><Data Name="TargetUserName">Administrator</Data>'
             '<Data Name="LogonType">10</Data><Data Name="IpAddress">91.240.118.172</Data></EventData></Event>')
        e = windows_xml_to_event(ET.fromstring(x), "win")
        self.assertEqual((e["kind"], e["ip"], e["extra"]["service"]), ("login_fail", "91.240.118.172", "rdp"))
        self.assertEqual(e["ts"].microsecond, 123456)

    def test_year_rollover(self):
        self.assertLessEqual(parse_syslog_time("Dec 31 23:59:59 x"), datetime.now(timezone.utc) + timedelta(days=1))


class Detection(unittest.TestCase):
    def setUp(self):
        self.e = Engine(default_config("linux"))

    def run_all(self, events):
        out = []
        for x in events:
            out += self.e.process(x)
        return {a["rule"] for a in out}

    def test_bruteforce_then_success(self):
        r = self.run_all([ev("login_fail", "1.2.3.4", "root", i) for i in range(6)] + [ev("login_ok", "1.2.3.4", "root", 30, service="ssh")])
        self.assertIn("brute_force", r)
        self.assertIn("bruteforce_success", r)

    def test_below_threshold_quiet(self):
        self.assertEqual(self.run_all([ev("login_fail", "1.2.3.4", "root", i) for i in range(3)]), set())

    def test_allowlist(self):
        self.assertEqual(self.run_all([ev("login_fail", "127.0.0.1", "root", i) for i in range(10)]), set())

    def test_portscan(self):
        self.assertIn("port_scan", self.run_all([ev("fw_drop", "5.5.5.5", sec=i, port=p) for i, p in enumerate(range(20, 40))]))

    def test_web(self):
        r = self.run_all([ev("http", "6.6.6.6", path="/a?id=1%20UNION%20SELECT%201", status=200, method="GET", agent="")])
        self.assertIn("web_sql_injection", r)
        r = self.run_all([ev("http", "6.6.6.7", path="/index.html", status=200, method="GET", agent="Mozilla")])
        self.assertEqual(r, set())


class Protect(unittest.TestCase):
    def test_never_blocks_private_or_allowlisted(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = default_config("linux")
            cfg["allowlist"].append("8.8.8.0/24")
            cfg["response"]["blocklist_file"] = os.path.join(d, "b.txt")
            r = Responder(cfg, Store(os.path.join(d, "x.db")))
            self.assertFalse(r.safe_to_block("10.0.0.5"))
            self.assertFalse(r.safe_to_block("8.8.8.8"))
            self.assertTrue(r.safe_to_block("185.220.101.45"))

    def test_commands_each_os(self):
        for b in ("ufw", "iptables", "firewalld", "pf", "windows"):
            self.assertIn("1.2.3.4", " ".join(block_commands("1.2.3.4", b)[0]))


class Integrity(unittest.TestCase):
    def test_change_detected(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "f.conf")
            open(p, "w").write("a")
            s = Store(os.path.join(d, "x.db"))
            fim.baseline(s, [p])
            self.assertEqual(fim.check(s, [p]), [])
            open(p, "w").write("b")
            self.assertEqual(fim.check(s, [p])[0]["title"], f"File modified: {p}")
            self.assertEqual(fim.check(s, [p]), [])  # alerts once per change


if __name__ == "__main__":
    unittest.main()
