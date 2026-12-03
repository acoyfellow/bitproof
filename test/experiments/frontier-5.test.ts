import { describe, expect, test } from "bun:test";
import { runCegisSynthesis } from "../../experiments/09-cegis-synthesis/run.ts";
import { BACKDOORED_WASM, createSelfRefusingLoader, VALID_GUARD_WASM } from "../../experiments/10-self-refusing-loader/run.ts";
import { runTemporalModelCheck } from "../../experiments/11-temporal-bitboard/run.ts";
import { runHybridAutoDelta } from "../../experiments/12-hybrid-reflex-autodelta/run.ts";
import { runProofOfDecisionChain } from "../../experiments/13-proof-of-decision-chain/run.ts";

describe("bitproof frontier 5 (experiments 09-13)", () => {
  test("09 CEGIS synthesizes 3/3 UNSAT guard with 0 gradients and 0 false denials", () => {
    const r = runCegisSynthesis();
    expect(r.all_unsat).toBe(true);
    expect(r.false_denials).toBe(0);
    expect(r.synthesized_gates).toBe(3);
  });

  test("10 self-refusing loader admits valid 55B GUARD and rejects backdoored WASM with 422", async () => {
    const loader = createSelfRefusingLoader();
    const ok = await loader.fetch(new Request("https://nano.local/handler.wasm", { method: "POST", body: VALID_GUARD_WASM }));
    expect(ok.status).toBe(200);
    const bad = await loader.fetch(new Request("https://nano.local/handler.wasm", { method: "POST", body: BACKDOORED_WASM }));
    expect(bad.status).toBe(422);
    const body = await bad.json();
    expect(body.reason).toBe("SafetyInvariantViolated");
    expect(body.counterexample).toBe(3);
  });

  test("11 64-bit temporal bitboard model-checks all 65,536 8-step trajectories with 0 counterexamples", () => {
    const r = runTemporalModelCheck();
    expect(r.trajectories_checked).toBe(65536);
    expect(r.counterexamples).toBe(0);
    expect(r.temporal_unsat).toBe(true);
    expect(r.benign_egress_before_secret_allowed).toBe(true);
  });

  test("12 hybrid reflex auto-patches all 3 fuzzy misses via 12B fast-weight delta", () => {
    const r = runHybridAutoDelta();
    expect(r.pass1_disagreements_caught_by_floor).toBe(3);
    expect(r.auto_deltas_promoted).toBe(3);
    expect(r.pass2_disagreements).toBe(0);
    expect(r.pass2_false_denials).toBe(0);
  });

  test("13 proof-of-decision chain verifies intact chain and catches 1-bit tamper", () => {
    const r = runProofOfDecisionChain(1000);
    expect(r.intact_chain_verified).toBe(true);
    expect(r.single_bit_tamper_detected).toBe(true);
    expect(r.pii_logged_bytes).toBe(0);
  });
});
