import { describe, expect, test } from "bun:test";
import { runSingleArtifactDemo } from "../../experiments/21-single-artifact-demo/run.ts";

describe("21-single-artifact-demo", () => {
  test("compiles, DPLL-proves, instruction-verifies (0 violations), and beats JS baseline with exact verdict parity", async () => {
    const r = await runSingleArtifactDemo();
    expect(r.artifact_bytes).toBe(83);
    expect(r.dpll_unsat).toBe(true);
    expect(r.instruction_verifier.valid).toBe(true);
    expect(r.instruction_verifier.violations).toBe(0);
    expect(r.instruction_verifier.guaranteedConstantTimeTermination).toBe(true);
    expect(r.exact_verdict_parity).toBe(true);
    expect(r.bitproof_ms).toBeLessThan(r.js_baseline_ms);
  });
});
