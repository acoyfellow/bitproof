import { describe, expect, test } from "bun:test";
import worker from "../../experiments/06-wasm-sat-worker/worker.ts";

describe("06-wasm-sat-worker", () => {
  test("proves all 3 invariants UNSAT and promotes valid guard", async () => {
    const res = await (
      await worker.fetch(
        new Request("https://bitproof.local/verify", {
          method: "POST",
          body: JSON.stringify({ brokenMode: 0 }),
        }),
      )
    ).json();
    expect(res.wasmBytes).toBe(131);
    expect(res.allUnsat).toBe(true);
    expect(res.gateOk).toBe(true);
  });

  test("catches broken guard with exact SAT counterexample bitmask (8 = priv_esc)", async () => {
    const res = await (
      await worker.fetch(
        new Request("https://bitproof.local/verify", {
          method: "POST",
          body: JSON.stringify({ brokenMode: 1 }),
        }),
      )
    ).json();
    expect(res.allUnsat).toBe(false);
    expect(res.gateOk).toBe(false);
    expect(res.rejection).toEqual({ _tag: "ProofNotUnsat", invariant: "priv_esc_never_allows" });
    const bad = res.proofs.find((p: { unsat: boolean }) => !p.unsat);
    expect(bad.counterexample).toBe(8);
  });
});
