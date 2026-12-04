#!/usr/bin/env python3
"""Sequential DNS queries for listed names (answered by the stick, no upstream) -> sustained decisions/s over USB serial."""
import random, socket, struct, sys, time
N = int(sys.argv[1]) if len(sys.argv) > 1 else 500
names = random.Random(7).sample([l.strip() for l in open("blocklist.names") if l.strip()], N)
t0 = time.time()
for n in names:
    pkt = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5); s.sendto(pkt, ("127.0.0.1", 5300)); s.recv(4096); s.close()
dt = time.time() - t0
print('{"queries": %d, "seconds": %.2f, "perSecond": %.1f}' % (N, dt, N / dt))
