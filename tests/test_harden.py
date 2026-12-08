import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from attackguard.harden import fix, linux, macos, windows
from attackguard.harden.model import Result
from attackguard.harden.report import html_report, text

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "hardening")
TODAY = date(2026, 12, 7)


def load(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as f:
        return json.load(f)


def by_id(rep, cid):
    return next(c for c in rep["checks"] if c["id"] == cid)


class WindowsChecks(unittest.TestCase):
    def setUp(self):
        self.facts = load("windows11_pro_office_pc.json")
        self.rep = windows.evaluate(self.facts, TODAY).to_dict()

    def test_eol_windows_detected(self):
        # Windows 11 24H2 Home/Pro lost support on 2026-10-13
        self.assertEqual(by_id(self.rep, "E8-OS-SUPPORTED")["status"], "FAIL")

    def test_enterprise_24h2_still_supported(self):
        self.facts["os"]["edition"] = "Enterprise"
        rep = windows.evaluate(self.facts, TODAY).to_dict()
        self.assertEqual(by_id(rep, "E8-OS-SUPPORTED")["status"], "PASS")

    def test_patch_age(self):
        self.assertEqual(by_id(self.rep, "E8-OS-PATCHED")["status"], "FAIL")  # 53 days old
        self.facts["last_security_update"] = "2026-12-01"
        self.assertEqual(by_id(windows.evaluate(self.facts, TODAY).to_dict(), "E8-OS-PATCHED")["status"], "PASS")

    def test_macros_fail_without_policy_and_pass_with(self):
        self.assertEqual(by_id(self.rep, "E8-MAC-DISABLED")["status"], "FAIL")
        for p in self.facts["office_policies"]:
            if p["app"] in ("word", "excel", "powerpoint"):
                p.update(vbawarnings=3, block_internet=1, packager_prompt=2)
        rep = windows.evaluate(self.facts, TODAY).to_dict()
        for cid in ("E8-MAC-DISABLED", "E8-MAC-INTERNET", "E8-MAC-SIGNED", "E8-UAH-OLE"):
            self.assertEqual(by_id(rep, cid)["status"], "PASS", cid)

    def test_asr_rules(self):
        self.facts["defender"]["asr_ids"] = [windows.ASR[k].upper() for k in ("office_child", "office_exec_content", "office_inject")]
        self.facts["defender"]["asr_actions"] = [1, 1, 1]
        rep = windows.evaluate(self.facts, TODAY).to_dict()
        self.assertEqual(by_id(rep, "E8-UAH-OFFICE-ASR")["status"], "PASS")

    def test_stale_account_and_password_policy(self):
        self.assertIn("olduser", by_id(self.rep, "E8-ADM-INACTIVE")["evidence"])
        self.assertEqual(by_id(self.rep, "WIN-PWLEN")["status"], "FAIL")

    def test_fix_ids_exist(self):
        for c in self.rep["checks"]:
            if c["fix_id"]:
                self.assertIn(c["fix_id"], fix.FIXES, c["id"])

    def test_reports_render(self):
        self.assertIn("Patch operating systems", text(self.rep))
        h = html_report(self.rep)
        self.assertIn("<!DOCTYPE html>", h)
        self.assertNotIn("<script", h)


class Maturity(unittest.TestCase):
    def test_levels(self):
        r = Result("x", "h", "workstation", "now")
        r.add("a", "patch_os", 1, "t", "PASS")
        r.add("b", "patch_os", 2, "t", "PASS")
        r.add("c", "patch_os", 3, "t", "FAIL")
        r.add("d", "macros", 1, "t", "NA")
        r.add("e", "mfa", 1, "t", "MANUAL")
        r.add("f", "backups", 1, "t", "PASS")
        r.add("g", "backups", 2, "t", "MANUAL")
        m = r.maturity()
        self.assertEqual(m["patch_os"]["level"], 2)
        self.assertIsNone(m["macros"]["level"])
        self.assertIsNone(m["mfa"]["level"])
        self.assertEqual(m["backups"]["level"], 1)          # ML2 cannot be verified automatically
        self.assertTrue(m["backups"]["unverified_above"])


class OtherPlatforms(unittest.TestCase):
    def test_macos(self):
        rep = macos.evaluate(load("macos15_reception.json"), TODAY).to_dict()
        self.assertEqual(by_id(rep, "MAC-FIREWALL")["status"], "FAIL")
        self.assertEqual(by_id(rep, "E8-OS-PATCHED")["status"], "FAIL")
        self.assertEqual(by_id(rep, "E8-OS-SUPPORTED")["status"], "PASS")

    def test_linux_eol_and_sysctl(self):
        f = {"os": {"id": "ubuntu", "version": "20.04", "name": "Ubuntu 20.04", "hostname": "h", "kernel": "5"},
             "graphical": False, "pkg": "apt", "pending_security": 3, "pending_total": 10, "last_pkg_change_days": 90,
             "sysctl": {"kernel.randomize_va_space": "0", "kernel.dmesg_restrict": "1"}, "ssh_installed": True,
             "ssh": {"permitrootlogin": "yes", "passwordauthentication": "yes"}, "firewall": "none"}
        rep = linux.evaluate(f, TODAY).to_dict()
        self.assertEqual(by_id(rep, "E8-OS-SUPPORTED")["status"], "FAIL")
        self.assertEqual(by_id(rep, "E8-OS-PATCHED")["status"], "FAIL")
        self.assertEqual(by_id(rep, "E8-ADM-ROOTSSH")["status"], "FAIL")
        self.assertIn("randomize_va_space", by_id(rep, "LNX-SYSCTL")["evidence"])
        self.assertEqual(by_id(rep, "E8-MAC-OFFICE")["status"], "NA")


class FixJournal(unittest.TestCase):
    def test_file_change_is_undone(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "conf.txt")
            with open(p, "w") as fh:
                fh.write("old")
            j = fix.Journal()
            j.write_file(p, "new")
            j.write_file(os.path.join(d, "created.txt"), "x")
            fix.undo_actions(j.actions)
            with open(p) as fh:
                self.assertEqual(fh.read(), "old")
            self.assertFalse(os.path.exists(os.path.join(d, "created.txt")))


class DashboardLogin(unittest.TestCase):
    def test_token_required(self):
        from attackguard.dashboard import serve
        from attackguard.store import Store
        with tempfile.TemporaryDirectory() as d:
            srv = serve(Store(os.path.join(d, "x.db")), "127.0.0.1", 0, background=True, token="secret123", data_dir=d)
            port = srv.server_address[1]
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/data")
            self.assertEqual(e.exception.code, 401)
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/data", headers={"Cookie": "ag_session=secret123"})
            self.assertEqual(urllib.request.urlopen(req).status, 200)
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()


class FactsFile(unittest.TestCase):
    def test_utf16_and_utf8(self):
        import tempfile
        from attackguard.__main__ import load_facts
        for enc in ("utf-16", "utf-8-sig", "utf-8"):
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
                f.write('{"os": {"caption": "Windows 11 Pro"}}'.encode(enc))
            self.assertEqual(load_facts(f.name)["os"]["caption"], "Windows 11 Pro")
            os.unlink(f.name)
