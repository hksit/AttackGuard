import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from attackguard import bots
from attackguard.__main__ import Runner
from attackguard.config import default_config
from attackguard.respond import unblock

CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0"
IP = "185.220.101.45"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t0 = datetime.now(timezone.utc) - timedelta(minutes=20)
        self.cmds = []
        p = mock.patch("attackguard.respond.subprocess.run", side_effect=lambda c, **k: self.cmds.append(" ".join(c)))
        p.start()
        self.addCleanup(p.stop)
        self.r = self.runner()

    def tearDown(self):
        self.r.store.db.close()
        self.tmp.cleanup()

    def runner(self, mode="auto", **kw):
        cfg = default_config("linux")
        cfg["database"] = os.path.join(self.tmp.name, "a.db")
        cfg["alerts"]["jsonl_file"] = ""
        cfg["response"].update(blocklist_file=os.path.join(self.tmp.name, "b.txt"), firewall="iptables")
        cfg["bot_defence"].update(mode=mode, **kw)
        cfg["sources"], cfg["file_integrity"] = [], {}
        return Runner(cfg, quiet=True)

    def ev(self, kind, ip, sec=0, user=None, **x):
        return {"ts": self.t0 + timedelta(seconds=sec), "source": "web", "kind": kind, "ip": ip, "user": user,
                "extra": x, "raw": ""}

    def web(self, ip, path, sec=0, status=200, method="GET", agent=CHROME):
        return self.ev("http", ip, sec, path=path, status=status, method=method, agent=agent)

    def feed(self, events):
        for e in events:
            for a in self.r.engine.process(e) + self.r.bots.process(e):
                self.r.handle(a)
        for a in self.r.bots.tick():
            self.r.handle(a)
        return {a["rule"] for a in self.r.store.alerts()}

    def banned(self):
        return {b["ip"] for b in bots.summary(self.r.store)["bans"] if b["active"]}


class Detect(Base):
    def test_credential_stuffing(self):
        r = self.feed([self.web(IP, "/login", i, 401, "POST") for i in range(12)])
        self.assertIn("bot_credential_stuffing", r)
        self.assertEqual(self.banned(), {IP})

    def test_few_mistyped_passwords_are_fine(self):
        self.assertEqual(self.feed([self.web(IP, "/login", i * 5, 401, "POST") for i in range(6)]), set())

    def test_flood_and_normal_browsing(self):
        page = [self.web("51.15.1.1", p, i // 30) for i in range(40) for p in ("/p%d" % i, "/a.css", "/b.js", "/c.png")]
        self.assertEqual(self.feed(page), set())
        self.assertIn("bot_http_flood", self.feed([self.web(IP, "/", 60 + i // 10) for i in range(300)]))
        self.assertEqual(self.banned(), {IP})

    def test_botnet_on_one_account(self):
        ok = [self.ev("login_ok", "51.15.1.9", 0, "anna", service="ssh")]
        net = [self.ev("login_fail", f"45.9.{i}.7", 10 + i + 60 * n, "anna") for n in range(2) for i in range(10)]
        anna = [self.ev("login_fail", "51.15.1.9", 200 + 9 * i, "anna") for i in range(2)]
        once = [self.ev("login_fail", "51.15.2.2", 230, "anna")]
        self.assertIn("bot_distributed_login", self.feed(ok + net + anna + once))
        self.assertEqual(self.banned(), {f"45.9.{i}.7" for i in range(10)})  # not Anna, not one mistyped password

    def test_sshd_double_line_counts_once(self):
        self.feed([self.ev(k, f"45.9.{i}.7", i, "bob") for i in range(10) for k in ("invalid_user", "login_fail")])
        self.assertEqual(self.banned(), set())

    def test_exploit_scanner(self):
        p = ["/.env", "/.git/config", "/vendor/phpunit/x/eval-stdin.php", "/boaform/admin", "/actuator/env"]
        self.assertIn("bot_exploit_scanner", self.feed([self.web(IP, x, i, 404) for i, x in enumerate(p)]))

    def test_web_botnet_alerts_without_ban(self):
        r = self.feed([self.web(f"45.9.{i}.7", "/login", i, 401, "POST") for i in range(25)])
        self.assertEqual((r, self.banned()), ({"bot_distributed_login"}, set()))

    def test_site_flood(self):
        r = self.feed([self.web(f"45.9.{i % 100}.7", "/", i / 200) for i in range(6100)])
        self.assertIn("bot_distributed_flood", r)

    def test_trap(self):
        self.r.store.db.close()
        self.r = self.runner(trap_paths=["/hidden/"])
        self.assertIn("bot_trap", self.feed([self.web(IP, "/hidden/x")]))

    def test_shared_address_not_banned(self):
        people = [self.web(IP, "/", i, agent=f"Browser {i}") for i in range(12)]
        r = self.feed(people + [self.web(IP, "/login", 20 + i, 401, "POST") for i in range(12)])
        self.assertIn("bot_credential_stuffing", r)
        self.assertEqual(self.banned(), set())


class Crawlers(Base):
    def test_verdicts(self):
        s = (".googlebot.com", ".google.com")
        names = {bots.DNS_CONTROL: "crawl-66-249-66-1.googlebot.com", "1.1.1.1": "crawl-1.googlebot.com",
                 "2.2.2.2": "vps.example.net", "3.3.3.3": None, "4.4.4.4": "x.evilgooglebot.com"}
        fwd = {"crawl-66-249-66-1.googlebot.com": {bots.DNS_CONTROL}, "crawl-1.googlebot.com": {"9.9.9.9"}}
        got = {ip: bots.check_crawler(ip, s, names.get, fwd.get) for ip in names}
        self.assertEqual(got, {bots.DNS_CONTROL: "real", "1.1.1.1": "fake", "2.2.2.2": "fake", "3.3.3.3": "fake",
                               "4.4.4.4": "fake"})
        self.assertEqual(bots.check_crawler("3.3.3.3", s, lambda i: None), "unknown")  # DNS broken here

    def flood_as_google(self, verdict):
        with mock.patch.object(bots, "check_crawler", return_value=verdict):
            return self.feed([self.web(IP, "/", i // 10, agent="Mozilla/5.0 (compatible; Googlebot/2.1)")
                              for i in range(300)])

    def test_fake_banned(self):
        self.assertIn("bot_fake_crawler", self.flood_as_google("fake"))
        self.assertEqual(self.banned(), {IP})

    def test_unknown_never_banned(self):
        self.assertNotIn("bot_fake_crawler", self.flood_as_google("unknown"))
        self.assertEqual(self.banned(), set())


class Bans(Base):
    def attack(self):
        self.feed([self.web(IP, "/login", i, 401, "POST") for i in range(12)])

    def expire(self):
        self.r.store.db.execute("UPDATE bot_bans SET expires='2020-01-01'")
        self.r.bots.last.data.clear()
        self.r.bots.tick()

    def test_ends_and_grows(self):
        mins = []
        for _ in range(5):
            self.attack()
            b = bots.summary(self.r.store)["bans"][0]
            mins.append(round((datetime.fromisoformat(b["expires"]) -
                               datetime.fromisoformat(b["banned_at"])).total_seconds() / 60))
            self.expire()
            self.assertEqual((self.banned(), self.r.store.blocked()), (set(), {}))
        self.assertEqual(mins, [60, 1440, 10080, 43200, 43200])
        self.assertEqual(sum("-D INPUT" in c for c in self.cmds), 5)

    def test_manual_unblock_and_return(self):
        self.attack()
        unblock(self.r.store, self.r.cfg, {IP})
        self.r.bots.tick()
        self.assertEqual(self.banned(), set())
        self.r.bots.last.data.clear()
        self.attack()
        self.assertEqual(self.banned(), {IP})

    def test_upgrades_earlier_suggestion(self):
        self.r.store.add_block(IP, "2026-01-01", "suggested before", False)
        self.attack()
        self.assertEqual(self.banned(), {IP})

    def test_old_logs_do_not_ban(self):
        self.t0 -= timedelta(days=2)
        self.attack()
        self.assertEqual((len(self.r.store.alerts()), self.banned()), (1, set()))

    def test_private_and_allowlist(self):
        self.r.engine.allow.append(__import__("ipaddress").ip_network("51.15.0.0/16"))
        for ip in ("10.0.0.9", "51.15.1.1"):
            self.feed([self.web(ip, "/login", i, 401, "POST") for i in range(12)])
        self.assertEqual(self.cmds, [])

    def test_brake(self):
        self.r.bots.c["max_bans_per_hour"] = 3
        r = self.feed([self.web(f"45.9.{n}.7", "/login", i, 401, "POST") for n in range(6) for i in range(12)])
        self.assertEqual(len(self.banned()), 3)
        self.assertIn("bot_ban_limit", r)

    def test_ssh_guessing_gets_timed_ban(self):
        self.feed([self.ev("login_fail", IP, i, "root", service="ssh") for i in range(6)])
        self.assertEqual(self.banned(), {IP})

    def test_default_only_suggests(self):
        self.r.store.db.close()
        self.r = self.runner("inherit")
        self.attack()
        self.assertEqual((self.cmds, self.r.store.blocked()[IP]["applied"]), ([], 0))

    def test_off(self):
        self.r.store.db.close()
        self.r = self.runner("off")
        self.attack()
        self.assertEqual(self.r.store.alerts(), [])

    def test_failed_firewall_is_not_reported_as_banned(self):
        with mock.patch("attackguard.respond.subprocess.run", side_effect=OSError("no firewall")):
            self.attack()
        self.assertEqual(self.banned(), set())

    def test_set_mode_keeps_settings(self):
        p = os.path.join(self.tmp.name, "c.json")
        with open(p, "w") as f:
            json.dump({"allowlist": ["1.2.3.4"], "bot_defence": {"trap_paths": ["/x/"]}}, f)
        bots.set_mode(p, "auto")
        with open(p) as f:
            self.assertEqual(json.load(f), {"allowlist": ["1.2.3.4"],
                                            "bot_defence": {"trap_paths": ["/x/"], "mode": "auto"}})


if __name__ == "__main__":
    unittest.main()
