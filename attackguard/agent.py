"""Agent mode: connect this machine to an AttackGuard Console.

    attackguard agent enroll <token>   join a console (token from the console's "Add machines" page)
    attackguard agent status           show the connection
    attackguard agent sync             check in once now
    attackguard agent leave            disconnect and remove blocks the console added
    attackguard agent release          end a network isolation locally (if the console cannot be reached)

Once enrolled, the normal service (attackguard watch) checks in every minute on a background thread: it sends
new alerts and the latest ASD Essential Eight result, and receives the shared block list and threat-intel IPs.
Alerts wait in the local database while the console cannot be reached, and are sent when it is back.
The private key is created here and never leaves this machine.
"""
from __future__ import annotations

import gzip
import hashlib
import http.client
import json
import os
import platform
import random
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import __version__
from .respond import Responder, block_commands, detect_backend, unblock

BATCH = 500


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Connect to a fixed IP but verify the certificate for the console's name (used while isolated, when
    DNS is blocked)."""

    def __init__(self, host, port, ip, **kw):
        super().__init__(host, port, **kw)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def console_dir(cfg):
    d = cfg.get("data_dir") or os.path.dirname(os.path.abspath(cfg["database"]))
    return os.path.join(d, "console")


class AgentError(Exception):
    pass


class Agent:
    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self.dir = console_dir(cfg)
        self.state_path = os.path.join(self.dir, "agent.json")
        self.opts = dict({"apply_shared_blocks": "auto", "send_hardening": True}, **(cfg.get("console") or {}))
        self.state = {}
        if os.path.exists(self.state_path):
            with open(self.state_path, encoding="utf-8") as f:
                self.state = json.load(f)
        self.store.db.execute("CREATE TABLE IF NOT EXISTS console_blocks (ip TEXT PRIMARY KEY, status TEXT)")
        self.store.db.commit()
        self.on_threats = None
        self.last_error = None

    @property
    def enrolled(self):
        return bool(self.state.get("agent_id"))

    def _save(self):
        tmp = f"{self.state_path}.{os.getpid()}.{threading.get_ident()}.tmp"   # safe if CLI and service save at once
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.state, f, indent=1)
        os.replace(tmp, self.state_path)

    # ------------------------------------------------------------ transport
    def _ctx(self, client_cert=True):
        ctx = ssl.create_default_context(cafile=os.path.join(self.dir, "ca.crt"))  # trust only our console's CA
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if client_cert:
            ctx.load_cert_chain(os.path.join(self.dir, "agent.crt"), os.path.join(self.dir, "agent.key"))
        return ctx

    def _post(self, url, path, body, ctx, timeout=30):
        u = urlparse(url)
        data = json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "Accept-Encoding": "gzip", "User-Agent": f"AttackGuard/{__version__}"}
        if len(data) > 2048:
            data = gzip.compress(data, 5)
            headers["Content-Encoding"] = "gzip"
        ips = self.state.get("console_ips") or []
        if self.state.get("isolated") and ips:
            conn = _PinnedHTTPS(u.hostname, u.port or 443, ips[0], context=ctx, timeout=timeout)
        else:
            conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=timeout)
        try:
            conn.request("POST", path, body=data, headers=headers)
            r = conn.getresponse()
            raw = r.read()
            if r.getheader("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
            out = json.loads(raw or b"{}")
            if r.status != 200:
                raise AgentError(f"console said {r.status}: {out.get('error', '')}")
            return out
        finally:
            conn.close()

    # ------------------------------------------------------------ enrolment
    def enroll(self, token, hostname=None):
        from .console.pki import fingerprint, key_pem, load_cert, make_csr, new_key, unpack_token, write_private
        url, secret, ca_fp = unpack_token(token)
        u = urlparse(url)
        # fetch the console CA once without verification, then accept it only if it matches the token's fingerprint
        raw_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        raw_ctx.check_hostname = False
        raw_ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=raw_ctx, timeout=20)
        try:
            conn.request("GET", "/api/v1/ca")
            ca_pem = conn.getresponse().read()
        finally:
            conn.close()
        try:
            got = fingerprint(load_cert(ca_pem))
        except Exception:
            raise AgentError(f"{url} did not return an AttackGuard Console certificate")
        if got != ca_fp:
            raise AgentError("the console's certificate does not match the token: possible interception. Not enrolled.")
        os.makedirs(self.dir, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.dir, 0o700)
        with open(os.path.join(self.dir, "ca.crt"), "wb") as f:
            f.write(ca_pem)
        key = new_key()
        host = hostname or socket.gethostname()
        resp = self._post(url, "/api/v1/enroll", {
            "token": secret, "csr": cert_pem_csr(make_csr(key, host)), "hostname": host, **_host_info()},
            self._ctx(client_cert=False))
        write_private(os.path.join(self.dir, "agent.key"), key_pem(key))
        with open(os.path.join(self.dir, "agent.crt"), "w", encoding="utf-8") as f:
            f.write(resp["cert"])
        self.state = {"url": url, "agent_id": resp["agent_id"], "enrolled_at": _now(),
                      "checkin_seconds": resp.get("checkin_seconds", 60)}
        if hostname:
            self.state["hostname"] = hostname   # display name chosen at enrolment instead of the computer name
        cur = self.store.db.execute("SELECT MAX(id) FROM alerts").fetchone()[0] or 0
        self.state["alert_cursor"] = max(0, cur - 200)   # send the most recent history too
        self._save()
        return resp["agent_id"]

    def _renew(self):
        from .console.pki import make_csr, new_key, key_pem, write_private
        key = new_key()
        resp = self._post(self.state["url"], "/api/v1/renew", {"csr": cert_pem_csr(make_csr(key, socket.gethostname()))},
                          self._ctx())
        write_private(os.path.join(self.dir, "agent.key.new"), key_pem(key))
        with open(os.path.join(self.dir, "agent.crt.new"), "w", encoding="utf-8") as f:
            f.write(resp["cert"])
        os.replace(os.path.join(self.dir, "agent.key.new"), os.path.join(self.dir, "agent.key"))
        os.replace(os.path.join(self.dir, "agent.crt.new"), os.path.join(self.dir, "agent.crt"))

    # ------------------------------------------------------------ check-in
    def _hardening(self):
        if not self.opts.get("send_hardening", True):
            return None
        path = os.path.join(os.path.dirname(self.dir), "hardening-latest.json")
        if not os.path.exists(path):
            return None
        with open(path, "rb") as f:
            raw = f.read()
        h = hashlib.sha256(raw).hexdigest()
        if h == self.state.get("hardening_hash"):
            return None
        self._pending_hardening_hash = h
        return json.loads(raw)

    def sync(self):
        """One check-in. Returns a short summary dict. Raises AgentError / OSError when the console is unreachable."""
        if not self.enrolled:
            raise AgentError("not enrolled: run 'attackguard agent enroll <token>'")
        cursor = int(self.state.get("alert_cursor", 0))
        rows = [dict(r) for r in self.store.db.execute(
            "SELECT * FROM alerts WHERE id>? ORDER BY id LIMIT ?", (cursor, BATCH)).fetchall()]
        status = {r["ip"]: r["status"] for r in self.store.db.execute("SELECT * FROM console_blocks")}
        self._pending_hardening_hash = None
        if not self.state.get("isolated"):
            self._remember_console_ips()
        body = {"isolation": self.state.get("isolation_status", "none"),
                "allowlist": {"allowlist": list(self.cfg.get("allowlist", [])),
                              "allow_blocking_private_ips": bool(self.cfg.get("response", {}).get("allow_blocking_private_ips"))},"hostname": self.state.get("hostname") or socket.gethostname(), **_host_info(), "alerts": rows,
                "blocks_rev": None if any(str(v).startswith("failed") for v in status.values()) else self.state.get("blocks_rev"), "threat_version": self.state.get("threat_version"),
                "block_status": status, "hardening": self._hardening()}
        resp = self._post(self.state["url"], "/api/v1/checkin", body, self._ctx())
        if rows:
            self.state["alert_cursor"] = max(r["id"] for r in rows)
        if self._pending_hardening_hash:
            self.state["hardening_hash"] = self._pending_hardening_hash
        if "blocks" in resp:
            self.apply_blocks(resp["blocks"])
            self.state["blocks_rev"] = resp["blocks_rev"]
        if "threat_ips" in resp:
            self._save_threats(resp["threat_ips"])
            self.state["threat_version"] = resp["threat_version"]
        if "isolate" in resp:
            self._enforce_isolation(bool(resp["isolate"]), int(resp.get("console_port") or urlparse(self.state["url"]).port or 443))
        self.state["checkin_seconds"] = resp.get("checkin_seconds", 60)
        self.state["last_checkin"] = _now()
        self._save()
        if resp.get("renew"):
            try:
                self._renew()
            except Exception as e:
                print(f"[attackguard] certificate renewal failed, will retry: {e}", file=sys.stderr)
        return {"sent_alerts": len(rows), "more": len(rows) == BATCH, "blocks": len(resp.get("blocks", [])) if "blocks" in resp else None}

    # ------------------------------------------------------------ isolation
    def _remember_console_ips(self):
        u = urlparse(self.state["url"])
        try:
            ips = sorted({i[4][0] for i in socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP)})
            if ips:
                self.state["console_ips"] = ips
        except OSError:
            pass

    def _enforce_isolation(self, want, port):
        from . import isolate
        have = bool(self.state.get("isolated"))
        if want == have and not (want and isolate.is_isolated() is False):
            return
        try:
            if want:
                isolate.isolate(self.state.get("console_ips") or [], port, self.dir)
                self.state.update(isolated=True, isolation_status=f"isolated since {_now()}")
                print("[attackguard] ISOLATED from the network by the AttackGuard Console (console link kept)",
                      file=sys.stderr)
            else:
                isolate.release(self.dir)
                self.state.update(isolated=False, isolation_status=f"released {_now()}")
                print("[attackguard] network isolation released by the console", file=sys.stderr)
        except Exception as e:
            self.state["isolation_status"] = f"failed: {e}"[:300]
        self._save()

    def release_isolation(self):
        from . import isolate
        isolate.release(self.dir)
        self.state.update(isolated=False, isolation_status=f"released locally {_now()}")
        if self.enrolled:
            self._save()

    # ------------------------------------------------------------ shared blocks
    def apply_blocks(self, blocks):
        from .isolate import is_local_address, local_protected
        mode = self.opts.get("apply_shared_blocks", "auto")
        want = {b["ip"]: b.get("reason", "") for b in blocks}
        lan = {b["ip"] for b in blocks if b.get("lan")}
        mine = local_protected()
        protected = mine | set(self.state.get("console_ips") or [])
        # on the console's own server, never cut another AttackGuard machine's console link (it is isolated instead)
        on_console_host = any(i in mine or is_local_address(i) for i in self.state.get("console_ips") or [])
        enrolled = {b["ip"] for b in blocks if b.get("agent")} if on_console_host else set()
        ours = {r["ip"]: r["status"] for r in self.store.db.execute("SELECT * FROM console_blocks")}
        local = self.store.blocked()
        resp = Responder(self.cfg, self.store)
        backend = detect_backend() if self.cfg.get("response", {}).get("firewall", "auto") == "auto" \
            else self.cfg["response"]["firewall"]
        for ip, reason in want.items():
            if ip in ours and ours[ip] in ("ok", "suggested", "already blocked"):
                continue
            if mode == "off":
                st = "skipped: shared blocking is off on this machine"
            elif ip in enrolled:
                st = "skipped: AttackGuard machine on the console server (isolated instead, keeps its console link)"
            elif is_local_address(ip) or not resp.safe_to_block(ip, allow_lan=ip in lan, protected=protected):
                st = "skipped: allowlisted, protected or private"
            elif ip in local and (local[ip]["applied"] or mode != "auto"):
                st = "already blocked"   # a block that was only suggested locally is still applied below
            else:
                cmds = block_commands(ip, backend)
                applied = False
                if mode == "auto":
                    try:
                        for c in cmds:
                            import subprocess
                            subprocess.run(c, check=True, capture_output=True, timeout=30)
                        applied, st = True, "ok"
                    except Exception as e:
                        st = f"failed: {e}"[:200]
                else:
                    st = "suggested"
                if st in ("ok", "suggested"):
                    with open(self.cfg["response"].get("blocklist_file", "blocklist-commands.txt"), "a", encoding="utf-8") as f:
                        f.write(f"# {_now()} console: {reason} [{'BLOCKED' if applied else 'suggested'}]\n")
                        for c in cmds:
                            f.write(" ".join(f'"{x}"' if " " in x else x for x in c) + "\n")
                    self.store.add_block(ip, _now(), f"console: {reason}"[:300], applied)
            self.store.db.execute("INSERT OR REPLACE INTO console_blocks VALUES (?,?)", (ip, st))
        for ip, st in ours.items():
            if ip in want:
                continue
            if st in ("ok", "suggested"):  # only remove blocks the console added here
                unblock(self.store, self.cfg, {ip})
            self.store.db.execute("DELETE FROM console_blocks WHERE ip=?", (ip,))
        self.store.db.commit()

    def _threat_path(self):
        return os.path.join(self.dir, "threat-ips.txt")

    def _save_threats(self, entries):
        tmp = f"{self._threat_path()}.{os.getpid()}.{threading.get_ident()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(entries))
        os.replace(tmp, self._threat_path())
        if self.on_threats:
            self.on_threats(entries)

    def cached_threats(self):
        if not os.path.exists(self._threat_path()):
            return []
        with open(self._threat_path(), encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip()]

    def leave(self):
        if self.state.get("isolated"):
            self.release_isolation()
        for ip, st in [(r["ip"], r["status"]) for r in self.store.db.execute("SELECT * FROM console_blocks")]:
            if st in ("ok", "suggested"):
                unblock(self.store, self.cfg, {ip})
        self.store.db.execute("DELETE FROM console_blocks")
        self.store.db.commit()
        for n in ("agent.json", "agent.key", "agent.crt", "ca.crt", "threat-ips.txt"):
            p = os.path.join(self.dir, n)
            if os.path.exists(p):
                os.remove(p)
        self.state = {}

    # ------------------------------------------------------------ background loop (inside the service)
    def start(self, engine=None):
        if engine is not None:
            self.on_threats = engine.set_shared_threats
            cached = self.cached_threats()
            if cached:
                engine.set_shared_threats(cached)

        from . import isolate
        if self.state.get("isolated") and isolate.is_isolated() is not True:
            # firewall rules may not survive a restart: put them back before anything else runs
            self.state["isolated"] = False
            self._enforce_isolation(True, urlparse(self.state["url"]).port or 443)

        def loop():
            delay = 0
            while True:
                if not os.path.exists(self.state_path):
                    print("[attackguard] left the console; stopped reporting", file=sys.stderr)
                    return
                try:
                    r = self.sync()
                    if self.last_error:
                        print("[attackguard] console connection restored", file=sys.stderr)
                    self.last_error, delay = None, 0
                    if r["more"]:
                        continue  # backlog after an outage: keep sending
                    wait = self.state.get("checkin_seconds", 60)
                except Exception as e:
                    if str(e) != self.last_error:
                        print(f"[attackguard] console check-in failed (alerts are kept and sent later): {e}", file=sys.stderr)
                    self.last_error = str(e)
                    delay = min(600, max(15, delay * 2))
                    wait = delay
                time.sleep(wait * random.uniform(0.9, 1.1))
        t = threading.Thread(target=loop, daemon=True, name="console-agent")
        t.start()
        return t


def cert_pem_csr(csr):
    from cryptography.hazmat.primitives import serialization
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def _host_info():
    return {"os": {"Windows": "windows", "Darwin": "macos", "Linux": "linux"}.get(platform.system(), platform.system()),
            "os_detail": platform.platform(), "version": __version__}


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
