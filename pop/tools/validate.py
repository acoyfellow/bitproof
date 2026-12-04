#!/usr/bin/env python3
"""Blocklist check through the live bridge: the stick's verdict must equal a host-side reference
(same 40-bit hashes, same parent-domain rule) for N listed names, N listed-subdomains, N popular names."""
import json, random, socket, struct, sys, time
N = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
names = [l.strip() for l in open("blocklist.names") if l.strip()]
listed = set(names)
def fnv40(s):
    h = 0xcbf29ce484222325
    for b in s.encode(): h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h & 0xFFFFFFFFFF
H = {fnv40(n) for n in names}
def ref(name, exact=False):
    parts = name.split(".")
    for i in range(len(parts) - 1):
        s = ".".join(parts[i:])
        if (s in listed) if exact else (fnv40(s) in H): return True
    return False
pop = [l.split(",")[1].strip() for l in open("tranco.csv")][:200000]
random.seed(24)
pos = random.sample(names, N)
sub = ["cdn%d.%s" % (i % 9, n) for i, n in enumerate(random.sample(names, N))]
neg = [d for d in pop if not ref(d)][:N]
# hash false positives on the full popular list: hashed verdict vs exact-string verdict
fp = sum(1 for d in pop if ref(d) and not ref(d, exact=True))
def q(name, client):
    qid = random.randrange(65536)
    pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
    s.sendto(pkt, ("127.0.0.1", 5300)); s.recv(4096); s.close()
    # score the stick's own verdict (bridge log), not the answer: some real domains resolve to 0.0.0.0 upstream (plex.direct)
    with open("/tmp/pocket.jsonl", "rb") as f:
        f.seek(-2048, 2); last = json.loads(f.read().splitlines()[-1])
    assert last["name"] == name, (last["name"], name)
    return last["block"]
res = {"listed": [0, 0], "listedSubdomain": [0, 0], "popularUnlisted": [0, 0]}
mism = []
t0 = time.time()
for label, group in (("listed", pos), ("listedSubdomain", sub), ("popularUnlisted", neg)):
    for i, n in enumerate(group):
        got, want = q(n, 9000 + i), ref(n)
        res[label][0 if got else 1] += 1
        if got != want: mism.append(n)
print(json.dumps({"perGroup": N, "blockedAllowed": res, "mismatchesVsReference": len(mism), "mismatchSample": mism[:5],
                  "hashFalsePositivesOnTranco200k": fp, "seconds": round(time.time() - t0, 1)}))
