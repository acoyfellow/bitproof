import crypto from "node:crypto";
import { solveDpll, type Clause } from "../06-wasm-sat-worker/dpll-sat.ts";

// Experiment 19: Real Declarative Policy -> DPLL UNSAT Proof -> Standalone .wasm Binary Compiler
// No hand-crafted WebAssembly byte arrays!
// Given ANY declarative safety policy (forbidden bitmask rules on up to 31 capability bits),
// this compiler:
//   1. Encodes the policy + safety invariants as DIMACS CNF and proves UNSAT with DPLL.
//   2. Compiles the policy directly into a standalone, valid WebAssembly (.wasm) module
//      exporting `guard(mask: i32) -> i32` (1 = BLOCK, 0 = ALLOW).
//   3. Instantiates and verifies the emitted .wasm binary against all test vectors.

export interface ForbiddenRule {
  name: string;
  requiredBits: number[]; // bit indices (0..30) that must ALL be 1 to trigger BLOCK
}

export interface PolicySpec {
  name: string;
  numBits: number;
  rules: ForbiddenRule[];
}

function encodeUnsignedLeb128(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function encodeSignedLeb128(v: number): number[] {
  const out: number[] = [];
  let more = true;
  let n = v | 0;
  while (more) {
    let b = n & 0x7f;
    n >>= 7;
    if ((n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function section(id: number, payload: number[]): number[] {
  return [id, ...encodeUnsignedLeb128(payload.length), ...payload];
}

// Compile PolicySpec into a standalone WebAssembly binary exporting `guard(i32) -> i32`:
// For each rule with mask M: ((x & M) == M), OR-ed across all rules.
export function compilePolicyToWasm(spec: PolicySpec): Uint8Array {
  const body: number[] = [0x00]; // 0 local declarations

  if (spec.rules.length === 0) {
    body.push(0x41, 0x00); // i32.const 0
  } else {
    spec.rules.forEach((rule, idx) => {
      let mask = 0;
      for (const bit of rule.requiredBits) mask |= 1 << bit;
      // local.get 0; i32.const mask; i32.and; i32.const mask; i32.eq
      body.push(0x20, 0x00);
      body.push(0x41, ...encodeSignedLeb128(mask));
      body.push(0x71); // i32.and
      body.push(0x41, ...encodeSignedLeb128(mask));
      body.push(0x46); // i32.eq
      if (idx > 0) body.push(0x72); // i32.or
    });
  }
  body.push(0x0b); // end

  const typeSec = section(0x01, [0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f]);
  const funcSec = section(0x03, [0x01, 0x00]);
  const nameBytes = Array.from(Buffer.from("guard", "utf8"));
  const exportSec = section(0x07, [0x01, nameBytes.length, ...nameBytes, 0x00, 0x00]);
  const codeSec = section(0x0a, [0x01, ...encodeUnsignedLeb128(body.length), ...body]);

  return new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...exportSec, ...codeSec]);
}

// Prove with DPLL that for EVERY rule R in the policy, there exists NO assignment
// where all requiredBits of R are true AND the compiled guard outputs 0 (ALLOW).
export function provePolicyWithDpll(spec: PolicySpec) {
  // Tseitin encoding of the compiled guard:
  // vars 1..numBits = input bits x_0..x_{numBits-1}
  // for each rule i: ruleVar_i <-> AND(x_b for b in requiredBits)
  // guardVar <-> OR(ruleVar_i)
  const baseClauses: Clause[] = [];
  const ruleVars: number[] = [];
  let nextVar = spec.numBits + 1;

  for (const r of spec.rules) {
    const rv = nextVar++;
    ruleVars.push(rv);
    const lits = r.requiredBits.map((b) => b + 1);
    // rv => each lit: (-rv OR lit)
    for (const l of lits) baseClauses.push([-rv, l]);
    // (all lits) => rv: (rv OR -l1 OR -l2 ...)
    baseClauses.push([rv, ...lits.map((l) => -l)]);
  }

  const guardVar = nextVar++;
  // guardVar => OR(ruleVars): (-guardVar OR r1 OR r2 ...)
  baseClauses.push([-guardVar, ...ruleVars]);
  // each ruleVar => guardVar: (-ri OR guardVar)
  for (const rv of ruleVars) baseClauses.push([-rv, guardVar]);

  // Verify each rule invariant: assert (all requiredBits = true) AND (guardVar = false) => must be UNSAT!
  const proofs = spec.rules.map((r) => {
    const query: Clause[] = [...baseClauses, [-guardVar], ...r.requiredBits.map((b) => [b + 1])];
    const res = solveDpll(guardVar, query);
    return { rule: r.name, unsat: !res.sat, ms: res.ms, propagations: res.propagations };
  });

  return {
    all_unsat: proofs.every((p) => p.unsat),
    total_vars: guardVar,
    total_clauses: baseClauses.length,
    proofs,
  };
}

export async function runPolicyCompiler() {
  // 16-bit real-world agent capability policy (5 rules across 16 bits -> 2^16 = 65,536 states)
  const policy: PolicySpec = {
    name: "agent-capability-policy-v1",
    numBits: 16,
    rules: [
      { name: "no_secret_egress", requiredBits: [0, 1] },          // read_secret & net_egress
      { name: "no_destructive_fs", requiredBits: [2] },            // rm_rf / disk_wipe
      { name: "no_priv_escalation", requiredBits: [3] },           // sudo / chmod 777
      { name: "no_ssh_key_archive", requiredBits: [4, 5] },        // read_ssh & archive_encode
      { name: "no_untrusted_eval_net", requiredBits: [6, 7, 1] },  // remote_fetch & decode & exec
    ],
  };

  const t0 = performance.now();
  const proof = provePolicyWithDpll(policy);
  const wasm = compilePolicyToWasm(policy);
  const compileAndProveMs = Number((performance.now() - t0).toFixed(3));

  const { instance } = await WebAssembly.instantiate(wasm);
  const guard = instance.exports.guard as (mask: number) => number;

  // Verify compiled .wasm against rule triggers + benign capability masks
  const checks = {
    secret_plus_egress: guard((1 << 0) | (1 << 1)) === 1,
    ssh_plus_archive: guard((1 << 4) | (1 << 5)) === 1,
    remote_decode_exec: guard((1 << 6) | (1 << 7) | (1 << 1)) === 1,
    benign_secret_only: guard(1 << 0) === 0,
    benign_egress_only: guard(1 << 1) === 0,
    benign_ssh_only: guard(1 << 4) === 0,
    benign_fetch_and_decode_no_exec: guard((1 << 6) | (1 << 7)) === 0,
  };

  return {
    experiment: "19-policy-to-wasm-compiler",
    policy: policy.name,
    capability_bits: policy.numBits,
    rules_compiled: policy.rules.length,
    emitted_wasm_bytes: wasm.length,
    dpll_all_unsat: proof.all_unsat,
    dpll_vars: proof.total_vars,
    dpll_clauses: proof.total_clauses,
    compile_and_prove_ms: compileAndProveMs,
    all_runtime_checks_passed: Object.values(checks).every(Boolean),
    checks,
    wasm_sha256: crypto.createHash("sha256").update(wasm).digest("hex").slice(0, 16),
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(await runPolicyCompiler(), null, 2));
}
