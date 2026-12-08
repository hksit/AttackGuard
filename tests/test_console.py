"""Central console: PKI, MFA, enrolment over mutual TLS, check-in, shared blocking, revocation, web sign-in."""
import http.client
import json
import os
import socket
import ssl
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

from attackguard.config import default_config
from attackguard.detectors import ThreatSet
from attackguard.store import Store

ATTACKER = "45.155.205.233"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Pure(unittest.TestCase):
    def test_threatset_cidr(self):
        t = ThreatSet(["1.2.3.4", "100.64.0.0/10", "198.18.0.0/15", "2001:db8::/32", "bad"])
        self.assertIn("1.2.3.4", t)
        self.assertIn("198.19.255.1", t)
        self.assertIn("2001:db8::1", t)
        self.assertNotIn("8.8.8.8", t)
        self.assertNotIn("not-an-ip", t)

    def test_totp_rfc6238(self):
        from attackguard.console import auth
        import base64
        secret = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(auth.totp(secret, 59, digits=6), "287082")     # RFC 6238 test vector (SHA1, 8->6 digits)
        self.assertEqual(auth.totp(secret, 1111111109), "081804")
        c = auth.check_totp(secret, auth.totp(secret, 1111111109), 0, t=1111111109)
        self.assertTrue(c)
        self.assertEqual(auth.check_totp(secret, auth.totp(secret, 1111111109), c, t=1111111109), 0)  # no replay

    def test_password(self):
        from attackguard.console import auth
        h = auth.hash_password("correct horse battery")
        self.assertTrue(auth.check_password("correct horse battery", h))
        self.assertFalse(auth.check_password("wrong", h))
        self.assertIsNotNone(auth.password_problem("short"))

    def test_feed_parse(self):
        from attackguard.console.feeds import parse
        txt = ('# comment\n1.2.3.4\n10.0.0.1\n{"cidr":"5.6.0.0/16","sblid":"SBL1"}\n'
               '9.9.9.9;comment\n0.0.0.0/0\n203.0.113.5\n2a00:1450::/32\n')
        self.assertEqual(parse(txt), {"1.2.3.4", "5.6.0.0/16", "9.9.9.9", "2a00:1450::/32"})

    def test_cef(self):
        from attackguard.console.integrations import cef
        line = cef({"rule": "ssh|bf", "title": "x", "severity": "high", "ip": "1.2.3.4", "detail": "a=b"}, "0.3")
        self.assertTrue(line.startswith("CEF:0|AttackGuard|AttackGuard Console|0.3|ssh\\|bf|x|8|"))
        self.assertIn("msg=a\\=b", line)


class LateralMovement(unittest.TestCase):
    def cfg(self):
        c = default_config("linux")
        c["allowlist"] = ["127.0.0.0/8"]
        return c

    def test_internal_attacker_is_escalated(self):
        from attackguard.detectors import Engine
        from datetime import datetime, timedelta, timezone
        T = datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc)
        e = Engine(self.cfg())
        out = []
        for i in range(6):
            out += e.process({"ts": T + timedelta(seconds=i), "source": "auth", "kind": "login_fail",
                              "ip": "192.168.1.50", "user": "bob", "extra": {"service": "ssh"}, "raw": ""})
        bf = next(a for a in out if a["rule"] == "brute_force")
        self.assertEqual(bf["severity"], "critical")                  # high -> critical when it comes from inside
        self.assertTrue(bf["title"].startswith("Inside your network"))
        self.assertIn("TA0008", bf["mitre"])
        out = []
        for i in range(12):
            out += e.process({"ts": T + timedelta(seconds=i), "source": "fw", "kind": "fw_drop", "ip": "10.0.0.7",
                              "user": None, "extra": {"port": 20 + i}, "raw": ""})
        self.assertEqual(next(a for a in out if a["rule"] == "port_scan")["severity"], "high")   # medium -> high
        # an outside attacker keeps the normal severity
        out = []
        for i in range(12):
            out += e.process({"ts": T + timedelta(seconds=i), "source": "fw", "kind": "fw_drop", "ip": "45.155.205.233",
                              "user": None, "extra": {"port": 20 + i}, "raw": ""})
        self.assertEqual(next(a for a in out if a["rule"] == "port_scan")["severity"], "medium")

    def test_first_remote_login_after_learning(self):
        from attackguard.detectors import Engine
        from datetime import datetime, timedelta, timezone
        d = tempfile.mkdtemp()
        st = Store(os.path.join(d, "a.db"))
        st.meta_set("logins_learning_since", (datetime.now(timezone.utc) - timedelta(days=30)).isoformat())
        st.add_known_login("alice", "10.0.0.5", "x")
        e = Engine(self.cfg())
        e.attach_store(st)
        now = datetime.now(timezone.utc)
        ev = lambda u, ip: {"ts": now, "source": "auth", "kind": "login_ok", "ip": ip, "user": u,
                            "extra": {"service": "rdp"}, "raw": ""}
        self.assertEqual(e.process(ev("alice", "10.0.0.5")), [])                       # seen before
        a = e.process(ev("Administrator", "10.0.0.9"))
        new = next(x for x in a if x["rule"] == "new_remote_login")
        self.assertEqual(new["severity"], "critical")      # admin account (high) from inside the network (+1)
        self.assertFalse([x for x in e.process(ev("Administrator", "10.0.0.9")) if x["rule"] == "new_remote_login"])
        self.assertIn(("Administrator", "10.0.0.9"), Store(os.path.join(d, "a.db")).known_logins())   # persisted

    def test_learning_period_is_quiet(self):
        from attackguard.detectors import Engine
        from datetime import datetime, timezone
        st = Store(os.path.join(tempfile.mkdtemp(), "a.db"))
        e = Engine(self.cfg())
        e.attach_store(st)                                      # fresh install: learning for 7 days
        a = e.process({"ts": datetime.now(timezone.utc), "source": "auth", "kind": "login_ok", "ip": "10.0.0.9",
                       "user": "bob", "extra": {"service": "ssh"}, "raw": ""})
        self.assertFalse([x for x in a if x["rule"] == "new_remote_login"])


class Isolation(unittest.TestCase):
    def test_linux_rules_keep_only_console_and_loopback(self):
        from attackguard.isolate import linux_commands, linux_release_commands, windows_commands, macos_rules
        cmds = [" ".join(c) for c in linux_commands(["10.0.0.2"], 8443) if c[0] == "iptables"]
        self.assertIn("iptables -A AG_ISOLATE -d 10.0.0.2 -p tcp --dport 8443 -j ACCEPT", cmds)
        self.assertIn("iptables -A AG_ISOLATE -i lo -j ACCEPT", cmds)
        self.assertEqual(cmds[-3:], ["iptables -A AG_ISOLATE -j DROP", "iptables -I INPUT 1 -j AG_ISOLATE",
                                     "iptables -I OUTPUT 1 -j AG_ISOLATE"])
        self.assertIn(["iptables", "-X", "AG_ISOLATE"], linux_release_commands())
        w = [" ".join(c) for c in windows_commands(["10.0.0.2"], 8443, "b.wfw")]
        self.assertEqual(w[0], "netsh advfirewall export b.wfw")                 # backup first, restored on release
        self.assertIn("blockinboundalways,blockoutbound", w[-1])
        self.assertIn("pass out quick proto tcp to { 10.0.0.2 } port 8443", macos_rules(["10.0.0.2"], 8443))

    def test_refuses_without_console_address(self):
        from attackguard.isolate import isolate
        with self.assertRaises(RuntimeError):
            isolate([], 8443, tempfile.mkdtemp())


class SharedBlocks(unittest.TestCase):
    def test_suggested_local_block_is_applied_in_auto_mode(self):
        """Regression: an IP that was only *suggested* locally must still be blocked when the console says so."""
        import subprocess
        from unittest import mock
        from attackguard.agent import Agent
        d = tempfile.mkdtemp()
        cfg = default_config("linux")
        cfg.update(data_dir=d, database=os.path.join(d, "a.db"))
        cfg["response"].update(firewall="iptables", blocklist_file=os.path.join(d, "bl.txt"))
        cfg["console"] = {"apply_shared_blocks": "auto"}
        st = Store(cfg["database"])
        st.add_block(ATTACKER, "t", "local alert", False)          # suggested only
        ag = Agent(cfg, st)
        with mock.patch.object(subprocess, "run") as run:
            ag.apply_blocks([{"ip": ATTACKER, "reason": "x"}])
            self.assertEqual(run.call_args[0][0], ["iptables", "-I", "INPUT", "-s", ATTACKER, "-j", "DROP"])
        self.assertTrue(st.blocked()[ATTACKER]["applied"])
        with mock.patch.object(subprocess, "run") as run:        # console unblock removes it again
            ag.apply_blocks([])
            self.assertEqual(run.call_args[0][0], ["iptables", "-D", "INPUT", "-s", ATTACKER, "-j", "DROP"])
        self.assertNotIn(ATTACKER, st.blocked())

    def test_console_host_keeps_link_of_enrolled_machine(self):
        import subprocess
        from unittest import mock
        from attackguard import agent as agmod
        d = tempfile.mkdtemp()
        cfg = default_config("linux")
        cfg.update(data_dir=d, database=os.path.join(d, "a.db"))
        cfg["response"].update(firewall="iptables", blocklist_file=os.path.join(d, "bl.txt"))
        st = Store(cfg["database"])
        ag = agmod.Agent(cfg, st)
        ag.state["console_ips"] = ["10.0.0.1"]
        with mock.patch("attackguard.isolate.local_protected", return_value={"10.0.0.1"}), \
                mock.patch.object(subprocess, "run") as run:       # this machine IS the console server
            ag.apply_blocks([{"ip": "10.0.0.66", "reason": "x", "lan": True, "agent": True},
                             {"ip": "10.0.0.77", "reason": "y", "lan": True, "agent": False}])
            self.assertEqual([c[0][0][4] for c in run.call_args_list], ["10.0.0.77"])
        status = dict(st.db.execute("SELECT ip, status FROM console_blocks").fetchall())
        self.assertTrue(status["10.0.0.66"].startswith("skipped: AttackGuard machine"))


@unittest.skipUnless(HAVE_CRYPTO, "needs the cryptography package")
class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from attackguard.console import server
        cls.tmp = tempfile.mkdtemp()
        cls.cdir = os.path.join(cls.tmp, "console")
        server.init(cls.cdir, ["localhost"], free_port(), free_port())
        cls.console = server.Console(cls.cdir)
        cls.sent = []
        cls.console.dispatcher._send = lambda ch, c, a: cls.sent.append((ch, a))
        cls.console.db.put("integrations", {"webhook": {"enabled": True, "url": "https://example.invalid/x",
                                                        "min_severity": "high"}})
        cls.console.serve(background=True)
        cls.secret, _ = cls.console.add_user("alice", "a long pass phrase 42", "admin")
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.console.shutdown()

    def make_agent(self, name):
        from attackguard.agent import Agent
        d = os.path.join(self.tmp, name)
        os.makedirs(d)
        cfg = default_config("linux")
        cfg["data_dir"] = d
        cfg["database"] = os.path.join(d, "a.db")
        cfg["response"]["blocklist_file"] = os.path.join(d, "blocklist.txt")
        cfg["response"]["firewall"] = "ufw"
        cfg["console"] = {"apply_shared_blocks": "suggest", "send_hardening": True}
        st = Store(cfg["database"])
        return Agent(cfg, st), st, d

    def add_alert(self, st, sev="high", ip=ATTACKER, title="SSH brute force"):
        st.add_alert({"ts": datetime.now(timezone.utc), "rule": "bruteforce", "severity": sev, "ip": ip,
                      "user": "root", "title": title, "detail": "d", "mitre": "T1110", "source": "auth"})

    def test_pro_agent_links_to_standard_machine(self):
        from attackguard.agent import cert_pem_csr
        from attackguard.console import pki
        c = self.console
        tok, _ = c.new_enroll_token("alice", 1, 4)
        secret = pki.unpack_token(tok)[1]
        enrol = lambda ip, **kw: c.enroll(dict({"token": secret, "hostname": "OFFICE-PC", "os": "windows",
                                                "csr": cert_pem_csr(pki.make_csr(pki.new_key(), "OFFICE-PC"))}, **kw), ip)
        std = enrol("10.1.1.5")["agent_id"]
        pro = enrol("10.1.1.5", edition="pro", standard_agent_id=std, version="pro-0.3.0")["agent_id"]
        # a Pro agent elsewhere cannot attach itself to OFFICE-PC
        other = enrol("10.1.1.99", edition="pro", standard_agent_id=std)["agent_id"]
        rows = {a["id"]: a for a in c.agent_rows()}
        self.assertEqual(rows[pro]["edition"], "pro")
        self.assertEqual(rows[pro]["part_of"], std)
        self.assertEqual(rows[std]["pro"]["id"], pro)
        self.assertIsNone(rows[other]["part_of"])
        self.assertEqual(rows[std]["edition"], "standard")
        before = c.overview()["agents"]["online"]
        self.assertEqual(before, sum(1 for a in rows.values() if not a["part_of"] and a["status"] == "online"))
        # check-in keeps the link; dropping standard_agent_id removes it
        agent = c.db.one("SELECT * FROM agents WHERE id=?", (pro,))
        c.checkin(agent, {"edition": "pro", "standard_agent_id": std, "hostname": "OFFICE-PC"}, "10.1.1.5")
        self.assertEqual(c.db.one("SELECT linked_to FROM agents WHERE id=?", (pro,))["linked_to"], std)
        c.checkin(agent, {"edition": "pro", "standard_agent_id": None, "hostname": "OFFICE-PC"}, "10.1.1.5")
        self.assertIsNone(c.db.one("SELECT linked_to FROM agents WHERE id=?", (pro,))["linked_to"])
        for a in (std, pro, other):
            c.db.x("UPDATE agents SET revoked=1 WHERE id=?", (a,))

    def test_full_flow(self):
        c = self.console
        tok, _ = c.new_enroll_token("alice", 1, 2)
        a1, st1, d1 = self.make_agent("pc1")
        a2, st2, d2 = self.make_agent("pc2")
        self.add_alert(st1)
        with open(os.path.join(d1, "hardening-latest.json"), "w") as f:
            json.dump({"generated": "2026-12-08", "role": "workstation", "maturity": {"mfa": {"level": 1, "name": "MFA"}},
                       "checks": []}, f)
        a1.enroll(tok, hostname="pc1")
        a2.enroll(tok, hostname="pc2")
        # token was for 2 machines only
        a3, _, _ = self.make_agent("pc3")
        with self.assertRaises(Exception):
            a3.enroll(tok, hostname="pc3")
        # key stays private on the agent
        self.assertEqual(os.stat(os.path.join(d1, "console", "agent.key")).st_mode & 0o077, 0) if os.name != "nt" else None

        r = a1.sync()
        self.assertEqual(r["sent_alerts"], 1)
        self.assertEqual(a1.sync()["sent_alerts"], 0)           # cursor moved, nothing re-sent
        rows = c.agent_rows()
        self.assertEqual({x["hostname"] for x in rows}, {"pc1", "pc2"})
        self.assertEqual(next(x for x in rows if x["hostname"] == "pc1")["maturity"], {"mfa": 1})
        c.dispatcher.flush()
        self.assertTrue(any(a["title"] == "SSH brute force" for ch, a in self.sent))

        # same attacker hits a second machine -> correlation alert + automatic block everywhere
        self.add_alert(st2, sev="medium", title="Port scan")
        a2.sync()
        self.assertTrue(c.db.one("SELECT 1 FROM alerts WHERE rule='multi_machine' AND ip=?", (ATTACKER,)))
        self.assertIn(ATTACKER, [b["ip"] for b in c.active_blocks()])
        a1.sync()
        self.assertIn(ATTACKER, st1.blocked())                    # suggest mode: recorded + commands written
        with open(os.path.join(d1, "blocklist.txt")) as f:
            self.assertIn(f"ufw insert 1 deny from {ATTACKER}", f.read())
        # LAN addresses can be blocked (compromised device), but never loopback, the protected list,
        # the console itself or the admin's own computer
        self.assertTrue(c.add_block("192.168.1.5", "lateral movement", "alice"))
        self.assertTrue(next(b for b in c.checkin(c.db.one("SELECT * FROM agents WHERE id=?", (a1.state["agent_id"],)),
                                                   {}, "127.0.0.1")["blocks"] if b["ip"] == "192.168.1.5")["lan"])
        c.remove_block("192.168.1.5", "alice")
        self.assertFalse(c.add_block("127.0.0.1", "x", "alice"))
        self.assertFalse(c.add_block("10.1.1.9", "x", "alice", requester="10.1.1.9"))   # your own PC
        c.db.put("policy", dict(c.policy(), allowlist=["10.0.0.1"]))
        self.assertFalse(c.add_block("10.0.0.1", "x", "alice"))                          # protected (gateway)
        c.db.put("policy", dict(c.policy(), allowlist=[], block_lan=False))
        self.assertFalse(c.add_block("192.168.1.6", "x", "alice"))                       # LAN blocking off
        c.db.put("policy", dict(c.policy(), block_lan=True))
        # unblock from the console reaches the machine
        c.remove_block(ATTACKER, "alice")
        a1.sync()
        self.assertNotIn(ATTACKER, st1.blocked())

        # threat-intel list reaches the agent and the detection engine
        c.db.put("manual_threat_ips", ["185.0.0.0/16"])
        from attackguard.console.feeds import recompute_version
        recompute_version(c.db)
        from attackguard.detectors import Engine
        eng = Engine(a1.cfg)
        a1.on_threats = eng.set_shared_threats
        a1.sync()
        self.assertIn("185.0.3.4", eng.bad_ips)

        # isolation: the console orders it, the agent applies it (firewall calls mocked here) and reports back
        from unittest import mock
        from attackguard import isolate
        with mock.patch.object(isolate, "isolate") as iso, mock.patch.object(isolate, "is_isolated", return_value=True):
            c.set_isolation(a1.state["agent_id"], True, "alice")
            a1.sync()
            self.assertEqual(iso.call_args[0][0], ["127.0.0.1"])          # only the console stays reachable
            self.assertTrue(a1.state["isolated"])
            a1.sync()
            self.assertTrue(c.db.one("SELECT isolation FROM agents WHERE id=?", (a1.state["agent_id"],))["isolation"]
                            .startswith("isolated since"))
        with mock.patch.object(isolate, "release") as rel:
            c.set_isolation(a1.state["agent_id"], False, "alice")
            a1.sync()
            self.assertTrue(rel.called)
            self.assertFalse(a1.state["isolated"])
        self.assertTrue(c.db.one("SELECT 1 FROM alerts WHERE rule='machine_isolated'"))

        # someone edits the never-block list on a machine -> alert on the console
        a1.cfg["allowlist"] = a1.cfg["allowlist"] + ["185.0.0.0/8"]
        a1.sync()
        al = c.db.one("SELECT * FROM alerts WHERE rule='allowlist_changed' AND agent_id=?", (a1.state["agent_id"],))
        self.assertIn("added 185.0.0.0/8", al["detail"])

        # a critical attack from one of our own machines (inside the network): blocked AND isolated
        c.db.x("UPDATE agents SET addr='10.20.0.50' WHERE id=?", (a2.state["agent_id"],))
        c.ingest(a1.state["agent_id"], "pc1", [{"id": 9001, "severity": "critical", "ip": "10.20.0.50", "rule": "bruteforce_success",
                                                "title": "Successful login after 6 failures", "ts": "2026-12-08T10:00:00"}])
        self.assertIn("10.20.0.50", [b["ip"] for b in c.active_blocks()])
        self.assertEqual(c.db.one("SELECT isolate FROM agents WHERE id=?", (a2.state["agent_id"],))["isolate"], 1)
        c.set_isolation(a2.state["agent_id"], False, "alice")
        c.remove_block("10.20.0.50", "alice")

        # revoked machine is refused
        c.db.x("UPDATE agents SET revoked=1 WHERE id=?", (a2.state["agent_id"],))
        with self.assertRaises(Exception) as e:
            a2.sync()
        self.assertIn("401", str(e.exception))

    def test_agent_api_needs_client_cert(self):
        ctx = ssl.create_default_context(cafile=os.path.join(self.cdir, "ca.crt"))
        conn = http.client.HTTPSConnection("localhost", self.console.cfg["agent_port"], context=ctx, timeout=10)
        conn.request("POST", "/api/v1/checkin", body=b"{}", headers={"Content-Type": "application/json"})
        self.assertEqual(conn.getresponse().status, 401)

    def web(self, method, path, body=None, cookie=None, csrf=None):
        ctx = ssl.create_default_context(cafile=os.path.join(self.cdir, "ca.crt"))
        conn = http.client.HTTPSConnection("localhost", self.console.cfg["admin_port"], context=ctx, timeout=10)
        h = {"Content-Type": "application/json"}
        if cookie:
            h["Cookie"] = cookie
        if csrf:
            h["X-CSRF-Token"] = csrf
        conn.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
        r = conn.getresponse()
        return r, r.read()

    def test_web_login_mfa_csrf(self):
        from attackguard.console import auth
        r, _ = self.web("GET", "/api/overview")
        self.assertEqual(r.status, 401)
        r, b = self.web("POST", "/api/login", {"user": "alice", "password": "a long pass phrase 42", "code": "000000"})
        self.assertEqual(r.status, 403)                                         # wrong MFA code
        # use the next time step so the code cannot collide with one used by another test
        code = auth.totp(self.secret)
        r, b = self.web("POST", "/api/login", {"user": "alice", "password": "a long pass phrase 42", "code": code})
        self.assertEqual(r.status, 200, b)
        cookie = r.getheader("Set-Cookie").split(";")[0]
        self.assertIn("HttpOnly", r.getheader("Set-Cookie"))
        self.assertIn("Secure", r.getheader("Set-Cookie"))
        self.assertIn("script-src 'self'", r.getheader("Content-Security-Policy"))
        csrf = json.loads(b)["csrf"]
        r, b = self.web("GET", "/api/overview", cookie=cookie)
        self.assertEqual(r.status, 200)
        r, _ = self.web("POST", "/api/blocks", {"ip": "8.8.4.4"}, cookie=cookie)          # no CSRF token
        self.assertEqual(r.status, 403)
        r, _ = self.web("POST", "/api/blocks", {"ip": "8.8.4.4", "reason": "t"}, cookie=cookie, csrf=csrf)
        self.assertEqual(r.status, 200)
        r, b = self.web("POST", "/api/enroll-tokens", {"hours": 1, "uses": 1}, cookie=cookie, csrf=csrf)
        self.assertTrue(json.loads(b)["token"].startswith("AG1."))
        r, b = self.web("GET", "/api/settings", cookie=cookie)
        self.assertEqual(json.loads(b)["integrations"]["webhook"]["url"], "********")   # secrets never sent back
        # changing the protected list needs a fresh authenticator code
        r, b = self.web("POST", "/api/settings/policy", {"allowlist": "203.0.113.9"}, cookie=cookie, csrf=csrf)
        self.assertEqual(r.status, 403)
        self.assertTrue(json.loads(b)["need_code"])
        time.sleep(max(0, 30.5 - time.time() % 30))      # next 30-second code (a code is accepted only once)
        r, b = self.web("POST", "/api/settings/policy", {"allowlist": "203.0.113.9", "code": auth.totp(self.secret)},
                        cookie=cookie, csrf=csrf)
        self.assertEqual(r.status, 200, b)
        self.assertTrue(self.console.db.one("SELECT 1 FROM alerts WHERE rule='allowlist_changed' AND user='alice'"))
        r, b = self.web("GET", "/api/audit", cookie=cookie)
        self.assertTrue(any(x["action"] == "block_add" for x in json.loads(b)))


if __name__ == "__main__":
    unittest.main()
