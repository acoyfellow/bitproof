import crypto from "node:crypto";
import { compilePolicyToWasm, provePolicyWithDpll, type PolicySpec } from "../19-policy-to-wasm-compiler/run.ts";
import { evalTemporalGuard, stepBitboard } from "../11-temporal-bitboard/run.ts";

// Experiment 21: Single-Artifact Proof-Carrying Guard + Independent WASM Instruction Verifier
// + Head-to-Head Benchmark vs Standard JS Regex/JSON Policy Engine
//
// Inspired by @superalesha's 4 levers:
//   1. Delete the abstraction stack -> head-to-head vs heavy JS baseline on identical 100k traces
//   2. Independent instruction-level verifier ("0 violations", 0 loops, 0 memory ops -> constant-time termination)
//   3. Capability-level enforcement (zero shell-obfuscation surface)
//   4. One single runnable command that compiles, proves, verifies, and benchmarks end-to-end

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

export { verifyWasmInstructions } from "../../src/verify.ts";
import { verifyWasmInstructions } from "../../src/verify.ts";

// Heavy Baseline: typical JS/TS agent guardrail (JSON state + array history + rule-object scan)
function evalJsBaseline(historyJson: string, event: { caps: string[] }): { block: number; nextJson: string } {
  const hist: string[][] = JSON.parse(historyJson);
  const next = [...hist.slice(-7), event.caps];
  const has = (c: string) => event.caps.includes(c);
  let block = 0;
  if (has("secret") && has("egress")) block = 1;
  if (has("rm_rf") || has("priv_esc")) block = 1;
  if (has("ssh") && has("archive")) block = 1;
  if (has("fetch") && has("decode") && has("egress")) block = 1;
  let seenSecret = false;
  for (const step of next) {
    if (step.includes("secret")) seenSecret = true;
    if (seenSecret && step.includes("egress")) block = 1;
  }
  return { block, nextJson: JSON.stringify(next) };
}

export async function runSingleArtifactDemo() {
  // 1. Compile + DPLL Prove
  const tCompile0 = performance.now();
  const proof = provePolicyWithDpll(POLICY);
  const wasm = compilePolicyToWasm(POLICY);
  const compileProveMs = Number((performance.now() - tCompile0).toFixed(3));

  // 2. Independent Instruction-Level Verification (0 violations!)
  const verify = verifyWasmInstructions(wasm);

  // 3. Instantiate compiled 83B .wasm
  const { instance } = await WebAssembly.instantiate(wasm);
  const guardWasm = instance.exports.guard as (mask: number) => number;

  // 4. Head-to-head benchmark on 100,000 identical capability flows
  const N = 100_000;
  const masks = [0x10, 0x01, 0x02, 0x04, 0x30, 0xc2]; // benign, secret, egress, rm_rf, ssh+archive, fetch+decode+egress
  const capEvents = [
    { caps: ["read"] },
    { caps: ["secret"] },
    { caps: ["egress"] },
    { caps: ["rm_rf"] },
    { caps: ["ssh", "archive"] },
    { caps: ["fetch", "decode", "egress"] },
  ];

  // Bitproof: 83 B WASM + 8 B 64-bit Temporal Bitboard in two 32-bit registers (ZERO BigInt heap allocs!)
  let bpBlocks = 0;
  let hi = 0;
  let lo = 0;
  const tBp0 = performance.now();
  for (let i = 0; i < N; i++) {
    const m = masks[i % masks.length];
    if (i % 6 === 0) { hi = 0; lo = 0; }
    const wb = guardWasm(m);
    const nHi = ((hi << 8) | (lo >>> 24)) | 0;
    const nLo = ((lo << 8) | (m & 0xff)) | 0;
    let seenSecret = 0;
    let tb = 0;
    for (let sh = 24; sh >= 0; sh -= 8) {
      const b = (nHi >>> sh) & 0xff;
      if (b & 0x0c) { tb = 1; break; }
      if (b & 0x01) seenSecret = 1;
      if (seenSecret && (b & 0x02)) { tb = 1; break; }
    }
    if (!tb) {
      for (let sh = 24; sh >= 0; sh -= 8) {
        const b = (nLo >>> sh) & 0xff;
        if (b & 0x0c) { tb = 1; break; }
        if (b & 0x01) seenSecret = 1;
        if (seenSecret && (b & 0x02)) { tb = 1; break; }
      }
    }
    const blk = wb | tb;
    if (!blk) { hi = nHi; lo = nLo; }
    bpBlocks += blk;
  }
  const bitproofMs = Number((performance.now() - tBp0).toFixed(2));

  // Heavy JS Baseline: JSON history + object rules
  let jsBlocks = 0;
  let histJson = "[]";
  const tJs0 = performance.now();
  for (let i = 0; i < N; i++) {
    const ev = capEvents[i % capEvents.length];
    if (i % 6 === 0) histJson = "[]";
    const r = evalJsBaseline(histJson, ev);
    if (!r.block) histJson = r.nextJson;
    jsBlocks += r.block;
  }
  const jsBaselineMs = Number((performance.now() - tJs0).toFixed(2));
  const speedup = Number((jsBaselineMs / Math.max(bitproofMs, 0.01)).toFixed(1));

  return {
    experiment: "21-single-artifact-demo",
    artifact_bytes: wasm.length,
    state_bytes_per_session: 8,
    dpll_unsat: proof.all_unsat,
    compile_and_prove_ms: compileProveMs,
    instruction_verifier: verify,
    benchmark_flows: N,
    bitproof_ms: bitproofMs,
    js_baseline_ms: jsBaselineMs,
    speedup_vs_js_baseline: `${speedup}x`,
    exact_verdict_parity: bpBlocks === jsBlocks,
    blocks_matched: `${bpBlocks}/${jsBlocks}`,
    sha256: crypto.createHash("sha256").update(wasm).digest("hex").slice(0, 16),
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(await runSingleArtifactDemo(), null, 2));
}
