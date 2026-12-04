# pop — a Cloudflare PoP on a $15 ESP32

One firmware for 1 or 2 M5StickC Plus sticks (ESP32-PICO-D4, 4 MB flash, 520 KB RAM, 0 PSRAM, 160 MHz).
Two sticks make a mini-internet: own networks, own DNS, own sites, one radio backbone.

| # | experiment | receipt | result |
|---|---|---|---|
| 01 | single PoP: DNS + agent egress | 024, 025 | 454k domains + 1 B/client sequence rules, p50 89 µs decision |
| 02 | dual PoP sync | 026 | attack starts on PoP 0, blocked on PoP 1; 1 B policy push; ESP-NOW RTT p50 2.3 ms |
| 03 | anycast failover | 027 | PoP powered off mid-attack: 0/629 lost, still blocked, state resyncs on boot |
| 04 | rate limit + global ban | 028 | 1 B/client; flood one PoP, banned on both; expires at 8 s |
| 05 | mini-internet | 029 | `.pop` DNS, web origins, route announce/withdraw, PoP 0 browses PoP 1 |

## What runs on each stick

- **454,305-domain blocklist** in flash (`data/0x40` at `0x160000`, 2.27 MB, 40-bit FNV-1a, memory-mapped + 1024-bucket RAM index).
- **Two proven 1.4 KB kernels**: DNS (`no_blocklist`, `no_internal_then_tunnel`, `no_tunnel_then_txt`) and HTTP agent egress (`no_cloud_metadata`, `no_blocklist`, `no_secret_egress`).
- **1 byte of state per client**: 25,000 DNS clients + 25,000 HTTP agents, plus 1 rate byte each (100 KB RAM).
- **ESP-NOW backbone** (12 B frames, no router): client state, adapter pushes, bans, bulk resync on HELLO, `.pop` route announcements (6 s TTL).
- **Own network**: Wi-Fi AP `pop-xxxx` at `10.77.<id>.1`, DHCP that hands out the stick as DNS, a DNS server on :53 (`.pop` zone, blocklist, kernels, rate limit), a web origin on :80.
- **Client side**: `J <ssid>` joins a peer PoP, `G <host>` resolves through the peer's DNS and fetches over HTTP.

Try it from a phone: join Wi-Fi `pop-0bb8`, open `http://hello.pop/`.

## Layout

```
pop/
  firmware/
    pop.inc            # blocklist mmap + DNS/HTTP kernels + ESP-NOW sync + screen
    app_main.c         # PoP boot path (drop-in for nano-worker-esp32 main.c)
    sdkconfig.pop      # sdkconfig deltas
    partitions.csv     # 4 MB flash layout
    dk_kernel.h        # proven DNS kernel
    hk_kernel.h        # proven HTTP kernel
    policies/          # dns-policy.json, http-policy.json
  tools/
    flash.sh           # builds once, flashes 1 or 2 connected sticks
    bridge.py          # auto-detects 1 or 2 sticks (default :5300/:8899, per-PoP :5301+i/:8891+i, ctl :8898)
    build_blocklist.py # builds 454,305-domain 40-bit FNV-1a binary
    validate.py        # 3,000-query stick vs host reference check
    throughput.py      # sustained decisions/s probe
  experiments/
    01-single-pop.sh   # DNS + agent egress on 1 PoP (receipts 024 + 025)
    02-dual-pop-sync.sh       # receipt 026
    03-anycast-failover.py    # receipt 027
    04-rate-limit-ban.py      # receipt 028
    05-mini-internet.py       # receipt 029
```

Serial protocol (bridge <-> stick, 115200): `D` dns decide, `H` http decide, `A` adapter (pushed to all), `S` stats,
`R [1]` reset (1 = all PoPs), `P` radio ping, `L n` rate limit, `N name` host+announce, `W name` withdraw, `T` routes,
`J ssid` join a peer, `G host [path]` fetch.

## Run

```bash
# Flash app only (~55s per stick) or app + blocklist (~4m per stick):
bash pop/tools/flash.sh
bash pop/tools/flash.sh ~/pocket/blocklist.bin

# Start the bridge (auto-detects 1 or 2 sticks):
python3 pop/tools/bridge.py

# Single-PoP or Dual-PoP scenarios:
bash pop/experiments/01-single-pop.sh
bash pop/experiments/02-dual-pop-sync.sh
```
