# bitproof

Block agent tool calls by what they do, not what they say.

bitproof checks the capabilities each tool call uses (`read_secret`, `net_egress`, `rm_rf`, ...). It keeps the last 8 calls in 8 bytes, so it can block "send data out after reading a secret." A DPLL SAT solver proves the deny rules, and they compile to a small WebAssembly guard. Live demo: https://bitproof.customer0.dev

**Hardware track:** [`pop/`](pop/) runs the same idea as a Cloudflare-style PoP on a $15 ESP32: DNS, egress firewall, rate limit, 1 B per client, two sticks syncing over radio, and the same PoP as a Worker on [pop.customer0.dev](https://pop.customer0.dev) sharing one state with the sticks. Receipts 024-030.

## Install

```bash
bun add github:acoyfellow/bitproof
```

Bun and Cloudflare Workers (wrangler bundles the TypeScript). No dependencies.

## Use

```ts
import { createGuard } from "@acoyfellow/bitproof";

const guard = createGuard({
  deny: { no_rm_rf: ["rm_rf"], no_ssh_archive: ["read_ssh", "archive"] },
  denyAfter: { no_secret_egress: { first: "read_secret", then: "net_egress" } },
});

// in your tool executor, before the real call:
const v = guard.check(session.state, ["net_egress"]);
if (!v.allow) return { error: `blocked by ${v.rule}` };
session.state = v.state; // [hi, lo], JSON-safe, 8 bytes
```

`createGuard` throws if the DPLL proof fails, the opcode check fails, or the wasm disagrees with the policy on any of the 256 inputs. `check` throws on an unknown capability name.

## Cloudflare Workers

Workers forbid runtime wasm compile. Build the module once and import it:

```bash
bun run bitproof build policy.json guard.wasm
# guard.wasm: 63 B | 3/3 deny rules UNSAT | 18 opcodes, 0 violations | 0/256 wrong
```

```ts
import guardWasm from "./guard.wasm"; // wrangler rule: CompiledWasm
const guard = createGuard(policy, { module: guardWasm });
```

Keep state in one Durable Object per agent session. See [`demo/worker.ts`](demo/worker.ts); the live demo runs it.

## Limits

- You map tool calls to capabilities. That mapping is the security boundary. Do it in the host, from the real call, not from model text.
- The proof covers `deny` rules. `denyAfter` rules are plain JS, tested against a reference model on 20,000 random sequences (`test/guard.test.ts`), not SAT-proven.
- 8 capabilities, 8 calls of history.
- Measured: ~50 ns per `check` in Bun (2M calls); `createGuard` ~3 ms.

---

# Research log

## 1. What pain this removes
Tiny edge guardrails (`Warden`, `03-frozen-ternary`) are fast, but fail in four ways:
1. Overwriting weights in place across generations causes catastrophic forgetting (**25% retention** after 20 generations).
2. Text classifiers have no machine-checked proof of their safety boundaries.
3. Full JavaScript Worker runtimes (`espworkerd` / QuickJS-NG + Web APIs) run out of RAM on 0-PSRAM microcontrollers.
4. Verification loops often depend on heavy external sandboxes or GPUs.

## 2. Quick start (30 seconds)
```bash
bun test
bun run experiments/02-fast-weight-ttt/run.ts
```
To re-run the Z3 formal proof locally:
```bash
uvx --from z3-solver python experiments/01-difflogic-sat/difflogic_sat.py
```

## 3. How it works
```text
Boolean/ternary micro-model (<=8,272 B, 0 multiplies)
  -> Z3 / SAT formal proof (UNSAT <1 ms)
  -> ModelGate domain rules (src/domain/model-gate.ts)
  -> Frozen base + 1 KB fast-weight delta (0 forgetting)
  -> Atomic hot-swap: 0.134 us in workerd | 9 us wasm3 on $15 ESP32
```

## 4. Receipts (observed evidence — `receipts/`)
| Receipt | Verdict | Measured result |
|---|---|---|
| [`001-espworkerd-0psram.json`](receipts/001-espworkerd-0psram.json) | `verified-disproved` | QuickJS-NG + Web APIs hit RAM ceiling at `177 KB` free on 0-PSRAM ESP32-PICO-D4 when parsing a `30.4 KB` module |
| [`002-workerd-cpp-binding.json`](receipts/002-workerd-cpp-binding.json) | `proven` | `12.03 µs/call` C++ ternary binding (`8,256 B`, `0` multiplies, 100k calls) · `0.134 µs` atomic hot-swap (`0` isolate restarts) |
| [`003-difflogic-sat.json`](receipts/003-difflogic-sat.json) | `proven` | `24 B` 6-gate Boolean circuit (`100%` on 12 Warden traces, `0` false denials) · 3 safety invariants formally proven **`UNSAT` in `<1 ms`** via Z3 |
| [`004-nano-worker-wasm3-esp32.json`](receipts/004-nano-worker-wasm3-esp32.json) | `proven` | `wasm3` Nano-Worker host on 0-PSRAM M5StickC Plus runs the Z3-proven `55 B` WASM `GUARD` in **`9 µs`** with **`169 KB` RAM free** + live `POST /handler.wasm` OTA |
| [`005-fast-weight-ttt.json`](receipts/005-fast-weight-ttt.json) | `proven` | 20-gen continual updates: overwrite-in-place **`5/20 (25%)`** vs frozen base + `1 KB` fast-weight delta **`20/20 (100%)`**, `0` false denials, `0` base mutations |
| [`022-compact-guard.json`](receipts/022-compact-guard.json) | `proven` | 256 B table + **1 B/session** (was 63 B wasm + 8 B). Equivalence proven over all 65,536 reachable states × 256 inputs (16.7M transitions, 0 mismatches). ESP32: **100,000 sessions in 100 KB**, **0.48 µs/step** vs 2.19 µs (014, same boot), 10,000/10,000 caught, 0 false denials. Bun: 11.5 ns/step |
| [`023-kernel-adapter.json`](receipts/023-kernel-adapter.json) | `proven` | Frozen **1,429 B kernel** + **1-byte rule adapter** (LoRA-style). All 32 adapters proven equal to compiling that sub-policy (537M transitions, 0 mismatches). ESP32, 100k sessions: **0.262 µs/step** (014: 2.193, 022: 0.490, same boot). Live adapter swap: rule off 0/10,000 caught, on 10,000/10,000. Fleet heatmap on the LCD at ~7 fps |
| [`024-pocket-dns-gateway.json`](receipts/024-pocket-dns-gateway.json) | `proven` | **454,305 blocked domains** (2.27 MB, 40-bit hashes in flash) **+ 1 B/client sequence memory** on one $15 ESP32, real `dig` traffic. Internal lookup then tunnel-shaped name: blocked. 0/3,001 mismatches vs reference. Stick decides in p50 89 µs; the serial link caps it at 73 q/s |
| [`025-agent-egress-proxy.json`](receipts/025-agent-egress-proxy.json) | `proven` | Forward proxy, the stick is the brain: agent reads `/.env` then POSTs, 403 `no_secret_egress`; other agents unaffected; cloud metadata and blocklisted hosts 403; rule toggled live with 1 byte. Real HTTP/HTTPS via curl |
| [`026-dual-pop-espnow-sync.json`](receipts/026-dual-pop-espnow-sync.json) | `proven` | **Two $15 ESP32 PoPs syncing over ESP-NOW (no router):** 12 B radio frames, p50 RTT 3.14 ms (~1.57 ms one-way, 20/20 pings). Internal DNS lookup or `/.env` read on PoP 0 (`4D04`) -> exfil **blocked on PoP 1 (`0BB8`)**. 1-byte adapter flip on PoP 0 updates PoP 1 live over radio |
| [`027-anycast-failover.json`](receipts/027-anycast-failover.json) | `proven` | **PoP powered off mid-attack:** 0/629 queries lost, exfil chain started on PoP 0 still blocked on PoP 1; PoP 0 boots in 1.65 s and pulls its state back over ESP-NOW |
| [`028-rate-limit-global-ban.json`](receipts/028-rate-limit-global-ban.json) | `proven` | **Global rate limit in 1 B/client:** flood PoP 0 -> request 11 refused, banned on PoP 1 too (one 12 B radio frame), bystanders fine, ban expires at 8 s. DNS REFUSED, HTTP 429 |
| [`029-mini-internet.json`](receipts/029-mini-internet.json) | `proven` | **A mini-internet on two $15 sticks:** own Wi-Fi, DHCP, `.pop` DNS, web origins, route announce/withdraw over ESP-NOW, anycast `hello.pop`. PoP 0 joins PoP 1 and browses `docs.pop` (200); ads -> `0.0.0.0`; DNS exfil blocked |
| [`030-cloud-edge-sync.json`](receipts/030-cloud-edge-sync.json) | `proven` | **Cloud edge + $15 edge, one state:** same kernels and blocklist in a Worker + DO. Tunnel blocked in the cloud after the stick saw the internal name; POST blocked on both sticks after the cloud saw `.env`; bans cross both ways in 138-201 ms |

## 5. What this deliberately does NOT do
- Does **not** run arbitrary JavaScript Workers on 0-PSRAM microcontrollers (proven disproved in `001`; `004` uses ahead-of-time WebAssembly instead).
- Does **not** depend on external sandboxes or GPUs.
- Does **not** count projections as proof (`status.json` and `test/receipts/ledger.test.ts` enforce `observed` vs `projected` vs `realized`).

## 6. Where to edit policy
One file: [`src/domain/model-gate.ts`](src/domain/model-gate.ts) (commands, events, and all 6 rejection rules). Every rule has a 1:1 behavioral test in [`test/domain/model-gate.test.ts`](test/domain/model-gate.test.ts).

## 7. Leverage (what this makes possible next)
- `receipts/schema.ts` + `test/receipts/ledger.test.ts` give any micro-model experiment a portable Gate-2 proof contract.
- The `55 B` Z3-proven Boolean circuit (`003`) compiles directly to WebAssembly and runs unmodified on `wasm3` (`004`) and V8.
- When a UI is added, it will use `effect/ui` + Tailwind against the same `ModelGate` domain model.

## 8. Known Limitations & Attack Surface (Try to Break It!)
We audited this repo adversarially and patched or explicitly scoped every shortcut:
- **Feature-extractor trust boundary:** Formal `UNSAT` proofs (`003`, `006`, `008`, `011`) prove properties of the *Boolean/temporal circuit* given its input bits — **not** that an upstream string parser cannot be evaded. Red-team obfuscation must be tested against the raw text model (`015`).
- **Real 1 KB ternary vs synthetic `005`:** Receipt `005` used synthetic prefix signatures and artificial `% 7` eviction. **Receipt `015` supersedes it** with a 100% un-rigged 1,024-byte 2-bit ternary model (char 4-grams + tokens) on 1,196 real Cloudflare CLI/dev commands (`10/10` unseen obfuscated attacks caught, `3/598 = 0.50%` held-out benign false denials — exact false denials printed).
- **Bounded checker vs general SAT:** The 131 B WebAssembly verifier (`006`, `008`) is an **8-bit bounded exhaustive checker** (`2^8`). For general arbitrary-variable CNF (`2^64`), use `experiments/06-wasm-sat-worker/dpll-sat.ts` (**Receipt `016`**, `1.36 ms` UNSAT on 64 vars).
- **In-memory state slots vs durable distributed actors:** Receipt `014` measures **10,000 in-memory 64-bit temporal state slots (`80 KB` RAM)** and RAM-to-buffer snapshotting (`440 µs`) — **not** durable disk `fsync`, network routing, or R2/S3 PUT latency.
- **Runtime scope:** `002` ran as standalone `clang++ -O3` (not yet linked into `workerd` JSG); `006`/`010` ran in Bun V8; ESP32 Wi-Fi OTA endpoints (`POST /handler.wasm`, `POST /delta`) are compiled and boot-verified over serial, pending live over-the-air Wi-Fi POST testing.
