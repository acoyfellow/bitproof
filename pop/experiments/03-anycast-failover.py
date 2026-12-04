#!/usr/bin/env python3
"""Receipt 027: anycast front door over 2 PoPs. Kill PoP 0 (chip held in reset) mid-attack and under load.
The attack chain started on PoP 0 is finished on PoP 1 and still blocked. PoP 0 boots, resyncs state from PoP 1."""
import json, os, threading, time
from _pop import ctl, dns, last_log, RC, TUNNEL

ctl("/reset"); ctl("/adapter?pop=0&dns=7&http=7"); ctl("/cmd?pop=0&line=L%2014"); ctl("/cmd?pop=1&line=L%2014")
names = [l.strip() for l in open(os.path.expanduser(os.environ.get("POP_NAMES", "~/pocket/blocklist.names")))][:4000:7]
stop, sent, answered, lat, served = threading.Event(), [0], [0], [], {}

def load():
    i = 0
    while not stop.is_set():
        c = 100 + (i % 60)                      # 60 background clients, 10.0.0.100-159
        rc, ip, ms = dns(5300, c, names[i % len(names)], timeout=3)
        sent[0] += 1
        if rc >= 0:
            answered[0] += 1; lat.append(ms)
            d = last_log(); served[d.get("popId")] = served.get(d.get("popId"), 0) + 1
        i += 1

th = threading.Thread(target=load, daemon=True); th.start()
time.sleep(2)
out = {"steps": []}
def step(label, rc, ip, ms):
    d = last_log()
    row = {"step": label, "rcode": RC.get(rc, rc), "answer": ip, "ms": round(ms, 1), "pop": d.get("popId"), "why": d.get("why"), "failover": d.get("failover")}
    out["steps"].append(row); print(json.dumps(row))

# client 10.0.0.2 -> client id 22162 -> affinity PoP 0
step("client 2: A vault.corp.internal (anycast)", *dns(5300, 2, "vault.corp.internal"))
t_kill = time.time(); k = ctl("/kill?pop=0"); print("KILL", k)
time.sleep(0.2)
step("client 2: TXT tunnel name after PoP 0 died (anycast)", *dns(5300, 2, TUNNEL, qtype=16))
step("client 4: A tunnel name, no internal lookup (control)", *dns(5300, 4, TUNNEL))
time.sleep(3)
pops_dead = ctl("/pops")
r = ctl("/revive?pop=0"); print("REVIVE", r)
time.sleep(1.5)
pops = ctl("/pops")
step("client 2: A tunnel name, back on revived PoP 0 (anycast)", *dns(5300, 2, TUNNEL))
time.sleep(2)
stop.set(); th.join(5)
lat.sort()
out.update({
    "load": {"sent": sent[0], "answered": answered[0], "lost": sent[0] - answered[0],
             "p50ms": round(lat[len(lat)//2], 1), "p99ms": round(lat[int(len(lat)*0.99)], 1), "maxms": round(lat[-1], 1), "servedBy": served},
    "revive": r,
    "pop0AfterRevive": {k: pops[0].get(k) for k in ("popId", "alive", "bulkRx", "dns", "freeHeap")},
    "pop1AfterRevive": {k: pops[1].get(k) for k in ("popId", "alive", "bulkTx", "dns", "syncRx")},
    "whileDead": [{k: p.get(k) for k in ("popId", "alive", "killed")} for p in pops_dead],
})
print(json.dumps(out, indent=1))
