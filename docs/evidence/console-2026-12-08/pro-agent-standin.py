"""Stand-in for the Rust Pro agent: speaks the same console protocol (enrol + mTLS check-in) with edition fields."""
import json, os, ssl, sys, urllib.request, base64, hashlib
sys.path.insert(0, "/home/user/attackguard")
from attackguard.console import pki
from attackguard.agent import cert_pem_csr
token, std_id, name, d = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))
url, secret, fp = pki.unpack_token(token)
os.makedirs(d, exist_ok=True)
ctx0 = ssl.create_default_context(); ctx0.check_hostname = False; ctx0.verify_mode = ssl.CERT_NONE
ca = urllib.request.urlopen(url + "/api/v1/ca", context=ctx0).read()
assert pki.fingerprint(ca) == fp, "fingerprint mismatch"
open(d + "/ca.crt", "wb").write(ca)
ctx = ssl.create_default_context(cafile=d + "/ca.crt")
key = pki.new_key()
body = {"token": secret, "csr": cert_pem_csr(pki.make_csr(key, name)), "hostname": name, "os": "linux",
        "version": "pro-0.3.0", "edition": "pro", "standard_agent_id": std_id or None, "agent_kind": "pro"}
r = json.load(urllib.request.urlopen(urllib.request.Request(url + "/api/v1/enroll", json.dumps(body).encode(),
                                                            {"Content-Type": "application/json"}), context=ctx))
open(d + "/agent.crt", "w").write(r["cert"]); pki.write_private(d + "/agent.key", pki.key_pem(key))
ctx.load_cert_chain(d + "/agent.crt", d + "/agent.key")
chk = {"hostname": name, "os": "linux", "version": "pro-0.3.0", "edition": "pro", "standard_agent_id": std_id or None,
       "isolation": "none", "alerts": [{"id": 1, "ts": "2026-12-08T12:40:00+00:00", "rule": "pro_ransomware", "severity": "critical",
       "ip": None, "user": "alice", "title": "Ransomware behaviour: 400 files renamed to .locked in 20 s",
       "detail": "Pro agent test alert", "mitre": "T1486", "source": "pro", "evidence": ""}]}
resp = json.load(urllib.request.urlopen(urllib.request.Request(url + "/api/v1/checkin", json.dumps(chk).encode(),
                                                               {"Content-Type": "application/json"}), context=ctx))
print(f"Pro agent '{name}' enrolled as {r['agent_id']}; check-in accepted {resp['accepted']} alert(s); isolate={resp['isolate']}")
