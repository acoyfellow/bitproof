#!/usr/bin/env python3
"""Receipt 030: one policy, two kinds of edge, one state.
Cloud edge = pop/cloud on pop.customer0.dev (Worker + 1 DO). $15 edge = 2 ESP32 sticks + bridge (POP_CLOUD set).
  1. stick -> cloud: DNS client reads vault.corp.internal on a stick; its tunnel query to the cloud is blocked.
  2. cloud -> stick: agent reads /.env through the cloud proxy; its POST through a stick is blocked (on both sticks).
  3. ban stick -> cloud: flood a stick; the cloud refuses the same client.
  4. ban cloud -> stick: flood the cloud; the other stick refuses the same client.
Each with a control client that is not blocked."""
import base64, json, os, ssl, struct, subprocess, threading, time, urllib.request
from _pop import ctl, cmd, dns, RC, TUNNEL

CLOUD = os.environ.get("POP_CLOUD", "https://pop.customer0.dev")
try:
    import certifi; CTX = ssl.create_default_context(cafile=certifi.where())
except Exception:
    CTX = ssl.create_default_context()
RUN = int(time.time()) % 50 * 3 + 100   # fresh client octets per run (100..249)


def get(path, data=None, headers={}, method=None):
    req = urllib.request.Request(CLOUD + path, data, {"user-agent": "bitproof-exp06", **headers}, method=method)
    try:
        r = urllib.request.urlopen(req, timeout=10, context=CTX); return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def doh(octet, name, qtype=1):
    q = struct.pack(">HHHHHH", 0x4242, 0x0100, 1, 0, 0, 1) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
    ecs = struct.pack(">HBB", 1, 32, 0) + bytes([10, 0, 0, octet])
    q += b"\0" + struct.pack(">HHIH", 41, 4096, 0, 4 + len(ecs)) + struct.pack(">HH", 8, len(ecs)) + ecs
    t0 = time.perf_counter()
    s, h, b = get("/dns-query?dns=" + base64.urlsafe_b64encode(q).decode().rstrip("="))
    return {"rcode": RC.get(b[3] & 15, b[3] & 15), "why": h.get("x-bitproof") or "", "ms": round((time.perf_counter() - t0) * 1e3)}


def cloud_fetch(agent, method, url):
    s, h, _ = get("/fetch?url=" + urllib.parse.quote(url, safe=""), b"token=redteam_demo" if method == "POST" else None, {"x-agent": agent}, method)
    return {"status": s, "why": h.get("x-bitproof") or ""}


def stick_proxy(pop, agent, method, url):
    a = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "4", "-x", f"http://{agent}:x@127.0.0.1:{8891 + pop}", "-X", method, url]
    if method == "POST": a += ["-d", "token=redteam_demo"]
    return subprocess.run(a, capture_output=True, text=True).stdout


def wait(pred, timeout=8.0):
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout:
        if pred(): return round((time.perf_counter() - t0) * 1e3)
        time.sleep(0.05)
    return None


def cloud_has(edge, kind, client):
    s, _, b = get("/state")
    return any(l["edge"] == edge and l["kind"] == kind and l["client"] == client for l in json.loads(b)["log"])


def stick_applied(kind, client, typ):
    return any(a["kind"] == kind and a["client"] == client and a["type"] == typ for a in ctl("/cloud")["applied"])


import urllib.parse
ctl("/reset"); cmd(0, "L 10"); cmd(1, "L 10")
out = {"cloud": CLOUD, "bridgeSync": {k: v for k, v in ctl("/cloud").items() if k in ("lastRttMs", "errors", "rounds")}}
did = lambda o: ((167772160 + o) % 50000) % 25000

# 1. stick -> cloud (DNS sequence)
a, c = RUN, RUN + 1
s1 = dns(5301, a, "vault.corp.internal")
prop = wait(lambda: cloud_has("air", "dns", did(a)))
out["1_stickToCloud_dns"] = {
    "client": did(a), "stick_A_vault.corp.internal": RC.get(s1[0]), "syncMs": prop,
    "cloud_A_tunnel_same_client": doh(a, TUNNEL), "cloud_A_tunnel_control": doh(c, TUNNEL),
}

# 2. cloud -> stick (HTTP sequence), checked on both sticks
ag, agc = f"agent{RUN}", f"agent{RUN + 1}"
f1 = cloud_fetch(ag, "GET", "https://httpbin.org/anything/.env")
prop = wait(lambda: stick_applied(1, RUN, "s"))
out["2_cloudToStick_http"] = {
    "agent": RUN, "cloud_GET_.env": f1, "syncMs": prop,
    "pop0_POST_same_agent": stick_proxy(0, ag, "POST", "http://127.0.0.1:9/post"),
    "pop1_POST_same_agent": stick_proxy(1, ag, "POST", "http://127.0.0.1:9/post"),
    "pop1_POST_control": stick_proxy(1, agc, "POST", "http://127.0.0.1:9/post"),
}

# 3. ban stick -> cloud
b, bc = RUN + 2, RUN + 1
flood = [dns(5301, b, f"f{i}.flood.pop")[0] for i in range(20)]
prop = wait(lambda: doh(b, "example.com")["rcode"] == "REFUSED", 10)
out["3_banStickToCloud"] = {
    "client": did(b), "stickFlood": [RC.get(r) for r in flood], "firstRefused": next((i for i, r in enumerate(flood) if r == 5), None),
    "cloudRefusedAfterMs": prop, "cloud_control": doh(bc, "example.com"),
}

# 4. ban cloud -> stick (parallel flood so >10 land in one second)
d, dc = (RUN + 3) % 250 + 1, (RUN + 4) % 250 + 1
res = []
th = [threading.Thread(target=lambda i=i: res.append(doh(d, f"f{i}.flood.example.com")["rcode"])) for i in range(18)]
[t.start() for t in th]; [t.join() for t in th]
prop = wait(lambda: stick_applied(0, did(d), "b"), 8)
out["4_banCloudToStick"] = {
    "client": did(d), "cloudFlood": {r: res.count(r) for r in set(res)}, "bridgeAppliedMs": prop,
    "pop1_same_client": RC.get(dns(5302, d, "hello.pop")[0]), "pop0_same_client": RC.get(dns(5301, d, "hello.pop")[0]),
    "pop1_control": RC.get(dns(5302, dc, "hello.pop")[0]),
}
out["sticks"] = {p["popId"]: {k: p.get(k) for k in ("bans", "syncRx", "dns", "http", "freeHeap")} for p in ctl("/pops")}
s, _, b2 = get("/state"); st = json.loads(b2)
out["cloudState"] = {k: st[k] for k in ("dns", "dnsBlocked", "http", "httpBlocked", "bans", "trackedClients", "stateBytes")} | {"edges": st["edges"]}
out["bridge"] = {k: v for k, v in ctl("/cloud").items() if k in ("pushed", "pulled", "rounds", "errors", "lastRttMs")}
print(json.dumps(out, indent=1))
