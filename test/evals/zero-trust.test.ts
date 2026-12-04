import { describe, expect, test } from "bun:test";
import { compilePolicyToWasm, solveDpll, verifyWasmInstructions, type Clause, type PolicySpec } from "../../src/index.ts";
import { evalTemporalGuard, stepBitboard } from "../../experiments/11-temporal-bitboard/run.ts";

const POLICY: PolicySpec = {
  name: "agent-capability-policy-v1",
  numBits: 16,
  rules: [
    { name: "no_secret_egress", requiredBits: [0, 1] },
    { name: "no_destructive_fs", requiredBits: [2] },
    { name: "no_priv_escalation", requiredBits: [3] },
    { name: "no_ssh_key_archive", requiredBits: [4, 5] },
    { name: "no_untrusted_eval_net", requiredBits: [6, 7, 1] },
  ],
};

function lcg(seed: number) {
  return () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed >>> 16; };
}

describe("zero-trust evals", () => {
  test("compiled .wasm matches an independent oracle on all 65,536 inputs", async () => {
    const { instance } = await WebAssembly.instantiate(compilePolicyToWasm(POLICY));
    const guard = instance.exports.guard as (m: number) => number;
    let mismatches = 0;
    for (let m = 0; m < 65536; m++) {
      const oracle = POLICY.rules.some((r) => r.requiredBits.every((b) => m & (1 << b))) ? 1 : 0;
      if (guard(m) !== oracle) mismatches++;
    }
    expect(mismatches).toBe(0);
  });

  test("instruction verifier rejects loop, memory, call and branch opcode mutations", () => {
    const wasm = compilePolicyToWasm(POLICY);
    const idx = wasm.length - 2; // final i32.or before end
    expect(wasm[idx]).toBe(0x72);
    for (const op of [0x03, 0x28, 0x10, 0x0c]) {
      const bad = new Uint8Array(wasm);
      bad[idx] = op;
      const r = verifyWasmInstructions(bad);
      expect(r.valid).toBe(false);
      expect(r.violations).toBeGreaterThan(0);
    }
  });

  test("2x32-bit temporal registers match BigInt reference on 120,000 random transitions", () => {
    const rand = lcg(1337);
    let mismatches = 0;
    for (let t = 0; t < 10_000; t++) {
      let big = 0n, hi = 0, lo = 0;
      for (let s = 0; s < 12; s++) {
        const b = rand() & 0xff;
        big = stepBitboard(big, b);
        hi = ((hi << 8) | (lo >>> 24)) | 0;
        lo = ((lo << 8) | b) | 0;
        let seen = 0, fast = 0;
        for (const w of [hi, lo]) {
          for (let sh = 24; sh >= 0 && !fast; sh -= 8) {
            const x = (w >>> sh) & 0xff;
            if (x & 0x0c) fast = 1;
            else { if (x & 0x01) seen = 1; if (seen && (x & 0x02)) fast = 1; }
          }
        }
        if (fast !== evalTemporalGuard(big)) mismatches++;
      }
    }
    expect(mismatches).toBe(0);
  });

  test("DPLL agrees with brute force on 40 random 3-SAT formulas (mixed SAT/UNSAT)", () => {
    const rand = lcg(2026);
    let mismatches = 0, sat = 0, unsat = 0;
    for (let f = 0; f < 40; f++) {
      const n = 8;
      const clauses: Clause[] = [];
      for (let c = 0; c < 36; c++) {
        const vs = new Set<number>();
        while (vs.size < 3) vs.add((rand() % n) + 1);
        clauses.push([...vs].map((v) => (rand() & 1 ? v : -v)));
      }
      const res = solveDpll(n, clauses);
      let brute = false;
      for (let m = 0; m < 1 << n && !brute; m++) {
        brute = clauses.every((cl) => cl.some((l) => (l > 0 ? !!(m & (1 << (l - 1))) : !(m & (1 << (-l - 1))))));
      }
      if (res.sat !== brute) mismatches++;
      if (res.sat) {
        sat++;
        for (const cl of clauses) if (!cl.some((l) => (l > 0 ? res.model.get(l) === true : res.model.get(-l) === false))) mismatches++;
      } else unsat++;
    }
    expect(mismatches).toBe(0);
    expect(sat).toBeGreaterThan(0);
    expect(unsat).toBeGreaterThan(0);
  });
});
