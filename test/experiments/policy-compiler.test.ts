import { describe, expect, test } from "bun:test";
import { runPolicyCompiler } from "../../experiments/19-policy-to-wasm-compiler/run.ts";

describe("19-policy-to-wasm-compiler", () => {
  test("compiles 16-bit 5-rule declarative policy, proves 5/5 UNSAT via DPLL, emits valid 83B .wasm, and passes all runtime checks", async () => {
    const r = await runPolicyCompiler();
    expect(r.rules_compiled).toBe(5);
    expect(r.emitted_wasm_bytes).toBe(83);
    expect(r.dpll_all_unsat).toBe(true);
    expect(r.all_runtime_checks_passed).toBe(true);
  });
});
