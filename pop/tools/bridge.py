#!/usr/bin/env python3
"""Cloudflare PoP bridge for 1 or 2 M5StickC Plus sticks. The host is only the network card; the stick decides.

Auto-discovers /dev/cu.usbserial-* (or pass explicit ports as args).
  Anycast : DNS 127.0.0.1:5300, HTTP proxy 127.0.0.1:8899. Client affinity (client % alive PoPs), health-checked,
            fails over to a live PoP when one stops answering.
  Per-PoP : PoP 0 -> DNS :5301, proxy :8891 | PoP 1 -> DNS :5302, proxy :8892
  Control : http://127.0.0.1:8898/stats | /pops | /ping | /adapter?pop=0&dns=7&http=7 | /reset
            /kill?pop=0 (holds EN low through RTS: the chip is off) | /revive?pop=0 | /cmd?pop=0&line=T
Every decision is appended to /tmp/pocket.jsonl.
"""
import base64, glob, http.server, json, os, select, socket, socketserver, ssl, sys, threading, time, urllib.parse, urllib.request, zlib
import serial

LOG = open("/tmp/pocket.jsonl", "a", buffering=1)
DNS_RULES = ["no_blocklist", "no_internal_then_tunnel", "no_tunnel_then_txt"]
HTTP_RULES = ["no_cloud_metadata", "no_blocklist", "no_secret_egress"]
STAT_KEYS = [
    "_", "dns", "dnsBlocked", "http", "httpBlocked", "maxStickUs", "blocklist", "mmap",
    "freeHeap", "dnsAdapter", "httpAdapter", "popId", "peerId", "syncTx", "syncRx", "rssi", "pingUs",
    "bans", "routes", "bulkTx", "bulkRx", "rateLimit", "staUp", "staIp", "apDns", "web",
]
RULE_RATE = 0x40


def why_of(rules, names):
    w = [r for i, r in enumerate(names) if rules & (1 << i)]
    if rules & RULE_RATE: w.append("rate_limited")
    return w


class Stick:
    def __init__(self, idx, port, baud=115200):
        self.idx, self.port = idx, port
        self.p = serial.Serial()
        self.p.port, self.p.baudrate, self.p.timeout = port, baud, 0.02
        self.p.dtr, self.p.rts = False, False
        self.p.open()
        self.lock, self.seq, self.buf = threading.Lock(), 0, b""
        self.pop_id = "0000"
        self.alive, self.killed = True, False
        self.wait_ready()
        st = self.stats()
        self.pop_id = st.get("popId", "0000")
        print(f"pop[{idx}] {port} id={self.pop_id} stats={st}", flush=True)

    def wait_ready(self):
        t = time.time()
        while time.time() - t < 30:
            if self.raw("S", "@S", timeout=0.5):
                return
        raise SystemExit(f"stick {self.port} did not answer")

    def reopen(self):
        """USB re-enumeration leaves a dead handle (Errno 6). Reopen the same port without toggling EN."""
        try: self.p.close()
        except Exception: pass
        try:
            self.p.dtr, self.p.rts = False, False
            self.p.open(); self.buf = b""; print(f"pop[{self.idx}] reopened {self.port}", flush=True)
        except Exception as e:
            print(f"pop[{self.idx}] reopen failed: {e}", flush=True)

    def raw(self, line, prefix, timeout=1.0):
        try:
            return self._raw(line, prefix, timeout)
        except (OSError, serial.SerialException):
            with self.lock: self.reopen()
            return None

    def _raw(self, line, prefix, timeout=1.0):
        with self.lock:
            self.p.write((line + "\n").encode())
            end = time.time() + timeout
            while time.time() < end:
                chunk = self.p.read(max(1, self.p.in_waiting))
                if chunk:
                    self.buf += chunk
                while b"\n" in self.buf:
                    l, self.buf = self.buf.split(b"\n", 1)
                    l = l.decode("ascii", "replace").strip()
                    if l.startswith(prefix):
                        return l.split()
        return None

    def stats(self):
        s = self.raw("S", "@S")
        d = dict(zip(STAT_KEYS, s or []))
        d["pop"] = self.idx
        d["port"] = self.port
        return d

    def ping(self):
        r = self.raw("P", "@P", timeout=1.5)
        if not r or len(r) < 4:
            return {"ok": False, "pop": self.idx, "popId": self.pop_id}
        rtt = int(r[1])
        return {"ok": rtt >= 0, "pop": self.idx, "popId": self.pop_id, "rttUs": rtt, "peerId": r[2], "rssi": int(r[3])}

    def kill(self):
        self.killed, self.alive = True, False
        self.p.rts = True          # EN low: chip held in reset

    def revive(self):
        self.p.rts = False
        self.killed = False
        t = time.time()
        while time.time() - t < 20:
            time.sleep(0.5)
            if self.raw("S", "@S", timeout=0.5):
                self.alive = True
                return time.time() - t
        return -1

    def decide(self, kind, client, payload, timeout=1.0, label=""):
        if self.killed:
            self.alive = False
            return None
        self.seq += 1
        seq = self.seq
        t0 = time.perf_counter()
        r = self.raw(f"{kind} {seq} {client} {payload}", f"@{kind} {seq} ", timeout=timeout)
        rtt = (time.perf_counter() - t0) * 1e6
        if not r:
            self.alive = False
            return None
        d = {
            "pop": self.idx, "popId": self.pop_id, "block": r[2] == "1",
            "rules": int(r[3], 16), "caps": int(r[4], 16), "stickUs": int(r[5]), "rttUs": round(rtt),
        }
        if len(r) > 6: d["state"] = int(r[6], 16)
        CLOUD.observe(kind, client, d, label or payload[:60])
        return d


STICKS = []


class Cloud:
    """Edge sync with the cloud PoP (pop/cloud). Pushes stick state changes + bans, pulls the cloud's and other edges'.
    Off unless POP_CLOUD is set, e.g. POP_CLOUD=https://pop.customer0.dev"""
    def __init__(self, base, edge="air"):
        self.base, self.edge, self.since = base.rstrip("/") if base else "", edge, 0
        self.known, self.banned, self.out, self.lock = {}, {}, [], threading.Lock()
        self.stats = {"pushed": 0, "pulled": 0, "rounds": 0, "errors": 0, "lastRttMs": None, "applied": []}
        self.ctx = ssl.create_default_context()
        try:
            import certifi; self.ctx = ssl.create_default_context(cafile=certifi.where())
        except Exception: pass

    def observe(self, kind, client, d, label):
        if not self.base: return
        k = 1 if kind == "H" else 0; c = client % 25000
        with self.lock:
            if "state" in d and self.known.get((k, c), 0) != d["state"]:
                self.known[(k, c)] = d["state"]
                self.out.append({"type": "s", "kind": k, "client": c, "val": d["state"], "name": label})
            if d["rules"] & RULE_RATE and time.time() - self.banned.get((k, c), 0) > 8:
                self.banned[(k, c)] = time.time()
                self.out.append({"type": "b", "kind": k, "client": c, "val": 0, "name": label})

    def apply(self, ev):
        live = [s for s in STICKS if s.alive and not s.killed]
        if not live: return
        k, c = ev["kind"], ev["client"] % 25000
        if ev["type"] == "s":
            self.known[(k, c)] = ev["val"]
            live[0].raw(f"U {k} {c} {ev['val']:02x}", "@U", timeout=0.5)
        else:
            self.banned[(k, c)] = time.time()
            live[0].raw(f"B {k} {c}", "@B", timeout=0.5)
        self.stats["applied"] = (self.stats["applied"] + [{"t": time.time(), **ev}])[-20:]

    def screens(self):
        """Mirror of each stick's LCD: event ring (E) + counters (S). Sent every round; ~1.5 KB."""
        out = {}
        for st in STICKS:
            if st.killed or not st.alive:
                out[st.pop_id] = {"alive": False}; continue
            e = st.raw("E", "@E", timeout=0.4)
            if not e or len(e) < 6: continue
            ev = []
            for item in (e[6].split("|") if len(e) > 6 else []):
                if len(item) >= 4: ev.append([item[0], int(item[1:3], 16), int(item[3]), item[4:].replace("~", " ")])
            now = time.time()
            if now - self.stat_at.get(st.pop_id, 0) > 1.0:
                self.stat_cache[st.pop_id] = {k: v for k, v in st.stats().items() if k not in ("_", "port")}
                self.stat_at[st.pop_id] = now
            out[st.pop_id] = {"alive": True, "head": int(e[1]), "us": int(e[2]), "bat": int(e[3]), "ds": e[4], "hs": e[5], "ev": ev, "stats": self.stat_cache.get(st.pop_id, {})}
        return out

    def loop(self):
        self.stat_cache, self.stat_at = {}, {}
        while self.base:
            with self.lock: push, self.out = self.out[:200], self.out[200:]
            try: scr = self.screens()
            except Exception as e: scr = {}; self.stats["lastError"] = "screens: " + str(e)[:100]
            body = json.dumps({"edge": self.edge, "since": self.since, "push": push, "screens": scr}).encode()
            t0 = time.perf_counter()
            try:
                req = urllib.request.Request(self.base + "/sync", body, {"content-type": "application/json", "user-agent": "bitproof-pop-bridge"})
                r = json.loads(urllib.request.urlopen(req, timeout=5, context=self.ctx).read())
                self.stats["lastRttMs"] = round((time.perf_counter() - t0) * 1000, 1)
                self.stats["pushed"] += len(push); self.stats["rounds"] += 1
                for i, v in r.get("snapshot", []):
                    self.apply({"type": "s", "kind": 1 if i >= 25000 else 0, "client": i % 25000, "val": v, "origin": "snapshot"})
                for ev in r.get("events", []):
                    self.apply(ev); self.stats["pulled"] += 1
                self.since = r.get("seq", self.since)
            except Exception as e:
                self.stats["errors"] += 1; self.stats["lastError"] = str(e)[:120]
                with self.lock: self.out = push + self.out
                time.sleep(1)
            time.sleep(0.1)


CLOUD = Cloud(os.environ.get("POP_CLOUD", ""), os.environ.get("POP_EDGE", "air"))


class Anycast:
    """Front door over all PoPs: client affinity, fail over to the next live PoP."""
    is_anycast = True
    pop_id = "any"

    def order(self, client):
        n = len(STICKS)
        return [STICKS[(client + k) % n] for k in range(n)]

    def decide(self, kind, client, payload, label=""):
        tried = []
        for st in self.order(client):
            if not st.alive and tried == [] and any(s.alive for s in STICKS if s is not st):
                tried.append(st.pop_id + ":down")
                continue
            d = st.decide(kind, client, payload, timeout=0.6, label=label)
            if d is not None:
                d["anycast"] = True
                d["failover"] = tried
                return d
            tried.append(st.pop_id + ":timeout")
        return None


def health_loop():
    while True:
        for s in STICKS:
            if not s.alive and not s.killed:
                if s.raw("S", "@S", timeout=0.3): s.alive = True
        time.sleep(1)


# ---------------- DNS ----------------
def qname_and_ecs(pkt):
    i, labels = 12, []
    while i < len(pkt) and pkt[i]:
        l = pkt[i]; labels.append(pkt[i + 1:i + 1 + l].decode("ascii", "replace")); i += 1 + l
    i += 1
    qtype = int.from_bytes(pkt[i:i + 2], "big"); i += 4
    qend = i
    ecs = None
    an, ns, ar = (int.from_bytes(pkt[o:o + 2], "big") for o in (6, 8, 10))
    if an == 0 and ns == 0:
        for _ in range(ar):
            if i + 11 > len(pkt): break
            i += 1 if pkt[i] == 0 else 2
            rtype = int.from_bytes(pkt[i:i + 2], "big"); rdlen = int.from_bytes(pkt[i + 8:i + 10], "big"); rd = pkt[i + 10:i + 10 + rdlen]; i += 10 + rdlen
            if rtype == 41:
                j = 0
                while j + 4 <= len(rd):
                    code, olen = int.from_bytes(rd[j:j + 2], "big"), int.from_bytes(rd[j + 2:j + 4], "big")
                    if code == 8: ecs = int.from_bytes(rd[j + 8:j + 4 + olen] or b"\0", "big")
                    j += 4 + olen
    return ".".join(labels).lower(), qtype, qend, ecs


def blocked_answer(pkt, qtype, qend):
    hdr = pkt[:2] + (b"\x81\x80" if qtype in (1, 28) else b"\x81\x83") + b"\x00\x01" + (b"\x00\x01" if qtype in (1, 28) else b"\x00\x00") + b"\x00\x00\x00\x00"
    body = pkt[12:qend]
    if qtype == 1: body += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + bytes(4)
    elif qtype == 28: body += b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10" + bytes(16)
    return hdr + body


def make_dns_handler(stick):
    class DNSHandler(socketserver.BaseRequestHandler):
        def handle(self):
            pkt, sock = self.request
            t0 = time.perf_counter()
            try:
                name, qtype, qend, ecs = qname_and_ecs(pkt)
            except Exception:
                return
            client = (ecs if ecs is not None else zlib.crc32(self.client_address[0].encode())) % 50000
            d = stick.decide("D", client, pkt.hex(), label=name)
            if d is None: return
            if d["block"] and d["rules"] & RULE_RATE:
                resp = pkt[:2] + b"\x81\x85" + pkt[4:6] + bytes(6) + pkt[12:qend]   # REFUSED
            elif d["block"]:
                resp = blocked_answer(pkt, qtype, qend)
            else:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2)
                try:
                    u.sendto(pkt, ("1.1.1.1", 53)); resp = u.recv(4096)
                except Exception:
                    resp = pkt[:2] + b"\x81\x82" + pkt[4:6] + bytes(6) + pkt[12:qend]
                finally:
                    u.close()
            sock.sendto(resp, self.client_address)
            d.update(kind="dns", client=client, name=name, qtype=qtype, why=why_of(d["rules"], DNS_RULES), e2eUs=round((time.perf_counter() - t0) * 1e6), t=time.time())
            LOG.write(json.dumps(d) + "\n")
    return DNSHandler


# ---------------- HTTP forward proxy ----------------
def pipe(a, b):
    socks = [a, b]
    try:
        while True:
            r, _, x = select.select(socks, [], socks, 30)
            if x or not r: return
            for s in r:
                data = s.recv(65536)
                if not data: return
                (b if s is a else a).sendall(data)
    finally:
        for s in socks:
            try: s.close()
            except Exception: pass


def make_proxy_handler(stick):
    class ProxyHandler(socketserver.StreamRequestHandler):
        def handle(self):
            t0 = time.perf_counter()
            head = b""
            while b"\r\n\r\n" not in head:
                c = self.connection.recv(4096)
                if not c: return
                head += c
            head, rest = head.split(b"\r\n\r\n", 1)
            lines = head.decode("latin-1").split("\r\n")
            method, target, ver = lines[0].split(" ", 2)
            hdrs = [l for l in lines[1:] if l]
            agent = 0
            for h in hdrs:
                if h.lower().startswith("proxy-authorization:") and "basic" in h.lower():
                    user = base64.b64decode(h.split()[-1]).decode("latin-1").split(":")[0]
                    agent = int(user[5:]) if user.startswith("agent") and user[5:].isdigit() else zlib.crc32(user.encode())
            agent %= 50000
            if method == "CONNECT":
                host, port, path = target.rsplit(":", 1)[0].strip("[]"), int(target.rsplit(":", 1)[1]), "-"
            else:
                u = urllib.parse.urlsplit(target)
                host, port, path = u.hostname or "", u.port or 80, (u.path or "/") + ("?" + u.query if u.query else "")
            d = stick.decide("H", agent, f"{method} {host} {path.replace(' ', '%20')[:300]}")
            why = why_of(d["rules"], HTTP_RULES) if d else []
            if d is None or d["block"]:
                pid = d["popId"] if d else "none"
                code = b"429 Too Many Requests" if d and d["rules"] & RULE_RATE else b"403 Forbidden"
                msg = (f"bitproof pop {pid} blocked {method} {host}: {','.join(why) or 'no verdict'}\n").encode()
                self.connection.sendall(b"HTTP/1.1 " + code + b"\r\nX-Bitproof: " + ",".join(why).encode() + b"\r\nX-Bitproof-Pop: " + pid.encode() + b"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(msg) + msg)
                status = 429 if d and d["rules"] & RULE_RATE else 403
            else:
                up_addr = ("127.0.0.1", 8787) if host.endswith(".pop") else (host, port)
                try:
                    up = socket.create_connection(up_addr, timeout=5)
                except Exception:
                    self.connection.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); up = None
                status = 502 if up is None else 200
                if up is not None:
                    if method == "CONNECT":
                        self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        if rest: up.sendall(rest)
                    else:
                        keep = [h for h in hdrs if not h.lower().startswith(("proxy-", "connection:"))]
                        if host.endswith(".pop"):
                            keep.append(f"X-Bitproof-Pop: {d['popId']}")
                            keep.append(f"X-Bitproof-Us: {d['stickUs']}")
                        up.sendall((f"{method} {path} {ver}\r\n" + "\r\n".join(keep) + "\r\nConnection: close\r\n\r\n").encode("latin-1") + rest)
                    pipe(self.connection, up)
            if d: d.update(kind="http", agent=agent, method=method, host=host, path=path[:120], why=why, status=status, e2eUs=round((time.perf_counter() - t0) * 1e6), t=time.time())
            LOG.write(json.dumps(d or {"kind": "http", "error": "no verdict", "host": host}) + "\n")
    return ProxyHandler


# ---------------- control ----------------
class Ctl(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path); q = dict(urllib.parse.parse_qsl(u.query))
        idx = int(q.get("pop", "0"))
        st = STICKS[idx] if 0 <= idx < len(STICKS) else STICKS[0]
        if u.path == "/adapter":
            r = st.raw("A %x %x" % (int(q.get("dns", "7"), 16), int(q.get("http", "7"), 16)), "@A")
        elif u.path == "/reset":
            if "pop" in q: r = st.raw("R", "@R")
            else: r = [s.raw("R", "@R") for s in STICKS]
        elif u.path == "/ping":
            r = st.ping()
        elif u.path == "/cloud":
            r = dict(CLOUD.stats, base=CLOUD.base, edge=CLOUD.edge, since=CLOUD.since)
        elif u.path == "/pops":
            r = [dict(s.stats(), alive=s.alive, killed=s.killed) if not s.killed else {"pop": s.idx, "popId": s.pop_id, "alive": False, "killed": True} for s in STICKS]
        elif u.path == "/kill":
            st.kill(); r = {"pop": st.idx, "popId": st.pop_id, "killed": True, "t": time.time()}
        elif u.path == "/revive":
            secs = st.revive(); r = {"pop": st.idx, "popId": st.pop_id, "bootSeconds": round(secs, 2), "alive": st.alive}
        elif u.path == "/cmd":
            line = q.get("line", "S")
            r = st.raw(line, "@" + line[0], timeout=float(q.get("timeout", "12")))
        else:
            r = st.stats()
        body = json.dumps(r).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)


class TUDP(socketserver.ThreadingMixIn, socketserver.UDPServer): daemon_threads = True
class TTCP(socketserver.ThreadingMixIn, socketserver.TCPServer): daemon_threads = True; allow_reuse_address = True


if __name__ == "__main__":
    ports = [a for a in sys.argv[1:] if a.startswith("/dev/")] or sorted(glob.glob("/dev/cu.usbserial-*"))
    if not ports:
        raise SystemExit("no /dev/cu.usbserial-* stick found")
    STICKS = [Stick(i, p) for i, p in enumerate(ports)]
    ANY = Anycast()
    threading.Thread(target=health_loop, daemon=True).start()
    if CLOUD.base: threading.Thread(target=CLOUD.loop, daemon=True).start()
    srvs = [
        TUDP(("127.0.0.1", 5300), make_dns_handler(ANY)),
        TTCP(("127.0.0.1", 8899), make_proxy_handler(ANY)),
        http.server.ThreadingHTTPServer(("127.0.0.1", 8898), Ctl),
    ]
    for i, s in enumerate(STICKS):
        srvs.append(TUDP(("127.0.0.1", 5301 + i), make_dns_handler(s)))
        srvs.append(TTCP(("127.0.0.1", 8891 + i), make_proxy_handler(s)))
    for srv in srvs:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    desc = " ".join(f"pop{i}({s.pop_id})=dns:{5301+i}/proxy:{8891+i}" for i, s in enumerate(STICKS))
    print(f"POP BRIDGE UP ({len(STICKS)} pop) anycast=dns:5300/proxy:8899 ctl=127.0.0.1:8898 {desc}", flush=True)
    while True:
        time.sleep(3600)
