# bitproof

**Proof-carrying micro-models (`<8 KB`, `0` multiplies) that prove their own safety boundaries locally (`<1 ms` Z3 UNSAT) and hot-swap in `0.13 µs` on `workerd` or `9 µs` in WebAssembly on a $15 0-PSRAM ESP32.**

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
