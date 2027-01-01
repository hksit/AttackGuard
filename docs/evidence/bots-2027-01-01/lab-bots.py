"""Simulated bots for the isolated test lab in run-evidence.sh. The target is fixed to the lab's own web server."""
import http.client
import sys
import time

TARGET = "93.184.200.1"   # exists only inside the lab's network namespace
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0"


def req(src, method, path, n=1, delay=0.0):
    ok = lost = 0
    last = ""
    for _ in range(n):
        try:
            c = http.client.HTTPConnection(TARGET, 80, timeout=1, source_address=(src, 0))
            c.request(method, path, headers={"User-Agent": CHROME})
            last = str(c.getresponse().status)
            ok += 1
            c.close()
        except OSError:
            lost += 1
            if lost >= 3:
                break   # blocked: stop trying
        time.sleep(delay)
    return ok, lost, last


kind, src = sys.argv[1], sys.argv[2]
t = time.time()
if kind == "passwords":
    ok, lost, last = req(src, "POST", "/login", int(sys.argv[3]) if len(sys.argv) > 3 else 400, 0.1)
elif kind == "flood":
    ok, lost, last = req(src, "GET", "/", 20000)
elif kind == "scanner":
    ok = lost = 0
    for p in ("/.env", "/.git/config", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/boaform/admin/formLogin",
              "/actuator/env", "/phpmyadmin/") * 50:
        a, b, last = req(src, "GET", p, 1, 0.3)
        ok, lost = ok + a, lost + b
        if lost >= 3:
            break
else:  # visitor: a real person
    ok, lost, last = req(src, "GET", "/", 1)
state = "BLOCKED by the firewall" if lost else f"served (last answer HTTP {last})"
print(f"{kind:10} {src:16} {ok} requests answered in {time.time() - t:.1f} s, then: {state}")
