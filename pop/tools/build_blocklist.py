#!/usr/bin/env python3
"""Build blocklist.bin: "BL40" + u32 count + 8 pad, then sorted unique 40-bit FNV-1a hashes (5 B, big-endian)."""
import hashlib, json, re, sys, urllib.request

SOURCES = [
    ("hagezi-ultimate", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt", False),
    ("oisd-big", "https://big.oisd.nl/domainswild2", False),
    ("stevenblack", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", True),
]
CAP = (0x2A0000 - 16) // 5
OK = re.compile(r"[a-z0-9._-]+")

def fnv40(s: bytes) -> int:
    h = 0xcbf29ce484222325
    for b in s:
        h ^= b
        h = (h * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h & 0xFFFFFFFFFF

def load(text, hosts):
    out = set()
    for l in text.splitlines():
        l = l.strip()
        if not l or l[0] in "#!": continue
        if hosts:
            p = l.split()
            if len(p) < 2 or p[0] not in ("0.0.0.0", "127.0.0.1"): continue
            l = p[1]
        l = l.lower().lstrip("*.").rstrip(".")
        if "." in l and OK.fullmatch(l) and l not in ("localhost", "0.0.0.0", "broadcasthost"): out.add(l)
    return out

def main(out_bin, out_names):
    names, meta = set(), []
    for name, url, hosts in SOURCES:
        raw = urllib.request.urlopen(url, timeout=60).read()
        s = load(raw.decode("utf-8", "ignore"), hosts)
        meta.append({"source": name, "url": url, "domains": len(s), "sha256_16": hashlib.sha256(raw).hexdigest()[:16]})
        names |= s
    hashes = sorted({fnv40(n.encode()) for n in names})
    collisions = len(names) - len(hashes)
    if len(hashes) > CAP: raise SystemExit(f"{len(hashes)} > capacity {CAP}")
    body = b"".join(h.to_bytes(5, "big") for h in hashes)
    blob = b"BL40" + len(hashes).to_bytes(4, "little") + bytes(8) + body
    open(out_bin, "wb").write(blob)
    open(out_names, "w").write("\n".join(sorted(names)) + "\n")
    print(json.dumps({"sources": meta, "uniqueDomains": len(names), "uniqueHashes": len(hashes), "hashCollisionsInList": collisions,
                      "bytes": len(blob), "capacity": CAP, "sha256_16": hashlib.sha256(blob).hexdigest()[:16]}))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "blocklist.bin", sys.argv[2] if len(sys.argv) > 2 else "blocklist.names")
