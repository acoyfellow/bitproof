# pop — Cloudflare PoP on a $15 ESP32

One firmware for single-PoP and dual-PoP setups on M5StickC Plus (ESP32-PICO-D4, 4 MB flash, 520 KB RAM, 0 PSRAM, 160 MHz).

## What runs on each stick

- **454,305-domain blocklist** in flash (`data/0x40` at `0x160000`, 2.27 MB, 40-bit FNV-1a, memory-mapped + 1024-bucket RAM index).
- **Two proven 1.4 KB kernels**: DNS (`no_blocklist`, `no_internal_then_tunnel`, `no_tunnel_then_txt`) and HTTP agent egress (`no_cloud_metadata`, `no_blocklist`, `no_secret_egress`).
- **1 byte of state per client**: 50,000 DNS clients + 50,000 HTTP agents in 100 KB RAM.
- **PoP-to-PoP edge sync over ESP-NOW**: 12-byte broadcast frames on 2.4 GHz (no router). Replicates 1-byte client state updates and 1-byte global adapter pushes between sticks in ~1 ms.

## Layout

```
pop/
  firmware/
    pop.inc            # blocklist mmap + DNS/HTTP kernels + ESP-NOW sync + screen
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
    02-dual-pop-sync.sh# cross-PoP state sync + 1-byte global policy push over ESP-NOW (receipt 026)
```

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
