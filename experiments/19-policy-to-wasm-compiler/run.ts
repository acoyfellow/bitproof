import crypto from "node:crypto";

// Experiment 19: Real Declarative Policy -> DPLL UNSAT Proof -> Standalone .wasm Binary Compiler
// No hand-crafted WebAssembly byte arrays!
// Given ANY declarative safety policy (forbidden bitmask rules on up to 31 capability bits),
// this compiler:
//   1. Encodes the policy + safety invariants as DIMACS CNF and proves UNSAT with DPLL.
//   2. Compiles the policy directly into a standalone, valid WebAssembly (.wasm) module
//      exporting `guard(mask: i32) -> i32` (1 = BLOCK, 0 = ALLOW).
//   3. Instantiates and verifies the emitted .wasm binary against all test vectors.

export { compilePolicyToWasm, provePolicyWithDpll } from "../../src/compiler.ts";
export type { PolicySpec, ForbiddenRule } from "../../src/compiler.ts";
import { compilePolicyToWasm, provePolicyWithDpll, type PolicySpec } from "../../src/compiler.ts";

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
