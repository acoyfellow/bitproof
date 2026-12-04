#!/usr/bin/env python3
"""Pocket gateway bridge. The host is only the network card; the stick decides.

  DNS  : UDP 127.0.0.1:5300. Raw query bytes go to the stick. Allowed -> forwarded to 1.1.1.1. Blocked -> 0.0.0.0 / NXDOMAIN.
         Client id = EDNS client-subnet address if present (dig +subnet=10.0.0.7/32), else source IP.
  HTTP : forward proxy 127.0.0.1:8899 (CONNECT + absolute-URI). Agent id = proxy user (http://agent7:x@127.0.0.1:8899).
  CTL  : http://127.0.0.1:8898/stats | /adapter?dns=7&http=7 | /reset
Every decision is appended to /tmp/pocket.jsonl.
"""
import base64, json, select, socket, socketserver, threading, time, urllib.parse, zlib, http.server, sys
import serial

PORT = "/dev/cu.usbserial-7952011438"
FAST_BAUD = int(sys.argv[1]) if len(sys.argv) > 1 else 115200
LOG = open("/tmp/pocket.jsonl", "a", buffering=1)
DNS_RULES = ["no_blocklist", "no_internal_then_tunnel", "no_tunnel_then_txt"]
HTTP_RULES = ["no_cloud_metadata", "no_blocklist", "no_secret_egress"]


class Stick:
    def __init__(self):
        self.p = serial.Serial()
        self.p.port, self.p.baudrate, self.p.timeout = PORT, 115200, 0.02
        self.p.dtr, self.p.rts = False, False
        self.p.open()
        self.lock, self.seq, self.buf = threading.Lock(), 0, b""
        self.wait_ready()
        if FAST_BAUD != 115200:
            r = self.raw("Z %d" % FAST_BAUD, "@Z", timeout=2)
            time.sleep(0.05)
            self.p.baudrate = FAST_BAUD
            self.p.reset_input_buffer()
            print("baud", FAST_BAUD, r, flush=True)
        print("stats", self.raw("S", "@S"), flush=True)

    def wait_ready(self):
        t = time.time()
        while time.time() - t < 30:
            r = self.raw("S", "@S", timeout=0.5)
            if r: return
        raise SystemExit("stick did not answer")

    def raw(self, line, prefix, timeout=1.0):
        with self.lock:
            self.p.write((line + "\n").encode())
            end = time.time() + timeout
            while time.time() < end:
                chunk = self.p.read(max(1, self.p.in_waiting))
                if chunk: self.buf += chunk
                while b"\n" in self.buf:
                    l, self.buf = self.buf.split(b"\n", 1)
                    l = l.decode("ascii", "replace").strip()
                    if l.startswith(prefix): return l.split()
        return None

    def decide(self, kind, client, payload):
        self.seq += 1
        seq = self.seq
        t0 = time.perf_counter()
        r = self.raw("%s %d %d %s" % (kind, seq, client, payload), "@%s %d " % (kind, seq))
        rtt = (time.perf_counter() - t0) * 1e6
        if not r: return None
        return {"block": r[2] == "1", "rules": int(r[3], 16), "caps": int(r[4], 16), "stickUs": int(r[5]), "rttUs": round(rtt)}


STICK = None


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
            i += 1 if pkt[i] == 0 else 2  # root name or pointer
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


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        pkt, sock = self.request
        t0 = time.perf_counter()
        try:
            name, qtype, qend, ecs = qname_and_ecs(pkt)
        except Exception:
            return
        client = (ecs if ecs is not None else zlib.crc32(self.client_address[0].encode())) % 50000
        d = STICK.decide("D", client, pkt.hex())
        if d is None: return
        if d["block"]:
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
        d.update(kind="dns", client=client, name=name, qtype=qtype, why=[r for i, r in enumerate(DNS_RULES) if d["rules"] & (1 << i)], e2eUs=round((time.perf_counter() - t0) * 1e6), t=time.time())
        LOG.write(json.dumps(d) + "\n")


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
        d = STICK.decide("H", agent, "%s %s %s" % (method, host, path.replace(" ", "%20")[:300]))
        why = [r for i, r in enumerate(HTTP_RULES) if d and d["rules"] & (1 << i)]
        if d is None or d["block"]:
            msg = ("bitproof stick blocked %s %s: %s\n" % (method, host, ",".join(why) or "no verdict")).encode()
            self.connection.sendall(b"HTTP/1.1 403 Forbidden\r\nX-Bitproof: " + ",".join(why).encode() + b"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(msg) + msg)
            status = 403
        else:
            try:
                up = socket.create_connection((host, port), timeout=5)
            except Exception as e:
                self.connection.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); up = None
            status = 502 if up is None else 200
            if up is not None:
                if method == "CONNECT":
                    self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    if rest: up.sendall(rest)
                else:
                    keep = [h for h in hdrs if not h.lower().startswith(("proxy-", "connection:"))]
                    up.sendall(("%s %s %s\r\n" % (method, path, ver) + "\r\n".join(keep) + "\r\nConnection: close\r\n\r\n").encode("latin-1") + rest)
                pipe(self.connection, up)
        if d: d.update(kind="http", agent=agent, method=method, host=host, path=path[:120], why=why, status=status, e2eUs=round((time.perf_counter() - t0) * 1e6), t=time.time())
        LOG.write(json.dumps(d or {"kind": "http", "error": "no verdict", "host": host}) + "\n")


# ---------------- control ----------------
class Ctl(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path); q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/adapter": r = STICK.raw("A %x %x" % (int(q.get("dns", "7"), 16), int(q.get("http", "7"), 16)), "@A")
        elif u.path == "/reset": r = STICK.raw("R", "@R")
        else:
            s = STICK.raw("S", "@S")
            r = dict(zip(["_", "dns", "dnsBlocked", "http", "httpBlocked", "maxStickUs", "blocklist", "mmap", "freeHeap", "dnsAdapter", "httpAdapter"], s or []))
        body = json.dumps(r).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)


class TUDP(socketserver.ThreadingMixIn, socketserver.UDPServer): daemon_threads = True
class TTCP(socketserver.ThreadingMixIn, socketserver.TCPServer): daemon_threads = True; allow_reuse_address = True


if __name__ == "__main__":
    STICK = Stick()
    for srv in (TUDP(("127.0.0.1", 5300), DNSHandler), TTCP(("127.0.0.1", 8899), ProxyHandler), http.server.ThreadingHTTPServer(("127.0.0.1", 8898), Ctl)):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("POCKET BRIDGE UP dns=127.0.0.1:5300 proxy=127.0.0.1:8899 ctl=127.0.0.1:8898", flush=True)
    while True: time.sleep(3600)
