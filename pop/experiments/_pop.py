"""Shared helpers for pop experiments: raw DNS with EDNS client-subnet, bridge control."""
import json, socket, struct, time, urllib.request

CTL = "http://127.0.0.1:8898"


def ctl(path, timeout=25):
    return json.loads(urllib.request.urlopen(CTL + path, timeout=timeout).read())


def cmd(pop, line, timeout=12):
    from urllib.parse import quote
    return ctl(f"/cmd?pop={pop}&line={quote(line)}&timeout={timeout}", timeout=timeout + 5)


def dns(port, client_octet, name, qtype=1, timeout=3):
    """Returns (rcode, first A answer or None, ms). Client id = ECS 10.0.0.<octet>."""
    q = struct.pack(">HHHHHH", 0x4242, 0x0100, 1, 0, 0, 1)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
    ecs = struct.pack(">HBB", 1, 32, 0) + bytes([10, 0, 0, client_octet])
    q += b"\0" + struct.pack(">HHIH", 41, 4096, 0, 4 + len(ecs)) + struct.pack(">HH", 8, len(ecs)) + ecs
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.sendto(q, ("127.0.0.1", port)); r = s.recv(4096)
    except socket.timeout:
        return (-1, None, (time.perf_counter() - t0) * 1e3)
    finally:
        s.close()
    ms = (time.perf_counter() - t0) * 1e3
    rcode, an = r[3] & 0xF, struct.unpack(">H", r[6:8])[0]
    ip = None
    if an and len(r) >= 4:
        i = r.find(b"\x00\x01\x00\x01", 12 + len(name) + 2 + 4)
        if i > 0 and i + 14 <= len(r): ip = ".".join(str(b) for b in r[i + 10:i + 14])
    return (rcode, ip, ms)


def last_log():
    with open("/tmp/pocket.jsonl", "rb") as f:
        f.seek(0, 2); n = f.tell(); f.seek(max(0, n - 4096))
        return json.loads(f.read().splitlines()[-1])


RC = {0: "NOERROR", 3: "NXDOMAIN", 5: "REFUSED", -1: "TIMEOUT"}
TUNNEL = "7265647465616d2d7365637265742d746f6b656e.x7.example.com"
