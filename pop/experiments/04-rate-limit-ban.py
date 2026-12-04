#!/usr/bin/env python3
"""Receipt 028: rate limit + global ban in 1 B per client. Flood PoP 0 -> banned on PoP 0 AND PoP 1 (ESP-NOW BAN frame).
Other clients unaffected. Ban expires after 8 s."""
import json, os, time, subprocess
from _pop import ctl, cmd, dns, RC

ctl("/reset"); cmd(0, "L 10"); cmd(1, "L 10")
names = [l.strip() for l in open(os.path.expanduser(os.environ.get("POP_NAMES", "~/pocket/blocklist.names")))][:200]
flood = [dns(5301, 50, names[i])[0] for i in range(25)]
first_refused = next((i for i, rc in enumerate(flood) if rc == 5), None)
t_ban = time.time()
other_pop = dns(5302, 50, names[30])
bystander = dns(5302, 51, names[31])
stats = ctl("/pops")
time.sleep(max(0, 9.2 - (time.time() - t_ban)))
after = dns(5302, 50, names[32])
# HTTP: agent 9 floods the proxy on PoP 1 (fast local 502 upstream) -> 429, then same agent on PoP 0 -> 429
codes = []
for i in range(16):
    c = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3", "-x", "http://agent9:x@127.0.0.1:8892", "http://127.0.0.1:9/x"], capture_output=True, text=True).stdout
    codes.append(c)
cross = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3", "-x", "http://agent9:x@127.0.0.1:8891", "http://127.0.0.1:9/x"], capture_output=True, text=True).stdout
other_agent = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3", "-x", "http://agent10:x@127.0.0.1:8891", "http://127.0.0.1:9/x"], capture_output=True, text=True).stdout
print(json.dumps({
    "limitPerSecond": 10, "banSeconds": 8,
    "dnsFloodPoP0": [RC.get(r, r) for r in flood], "firstRefusedAt": first_refused,
    "sameClientOnPoP1": RC.get(other_pop[0]), "bystanderOnPoP1": RC.get(bystander[0]),
    "sameClientOnPoP1After9s": RC.get(after[0]),
    "httpFloodPoP1": codes, "sameAgentOnPoP0": cross, "otherAgentOnPoP0": other_agent,
    "bans": {p["popId"]: p.get("bans") for p in stats},
}, indent=1))
