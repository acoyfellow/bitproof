import { describe, expect, test } from "bun:test";
import { initialGateState, promoteModel, type ModelCandidate } from "../../src/domain/model-gate.ts";

const BASE = "base-sha256-v1";

function validCandidate(overrides: Partial<ModelCandidate> = {}): ModelCandidate {
  return {
    id: "difflogic-guard-v1",
    baseSha256: BASE,
    bytes: 24,
    falseDenials: 0,
    proofs: [{ invariant: "secret_plus_egress_never_allows", unsat: true, proofMs: 0.4, solver: "z3" }],
    ...overrides,
  };
}

describe("ModelGate domain rules", () => {
  test("promotes a valid, proof-carrying, regression-free model", () => {
    const res = promoteModel(initialGateState(BASE), validCandidate());
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.state.activeGeneration).toBe(1);
      expect(res.event._tag).toBe("ModelPromoted");
    }
  });

  test("rejects when base weights were mutated (anti-forgetting invariant)", () => {
    const res = promoteModel(initialGateState(BASE), validCandidate({ baseSha256: "mutated" }));
    expect(res).toEqual({ ok: false, rejection: { _tag: "BaseWeightsMutated" } });
  });

  test("rejects when model exceeds 8,272-byte micro-model budget", () => {
    const res = promoteModel(initialGateState(BASE), validCandidate({ bytes: 9000 }));
    expect(res).toEqual({ ok: false, rejection: { _tag: "SizeBudgetExceeded", bytes: 9000, maxBytes: 8272 } });
  });

  test("rejects when regression gate observes any false denials", () => {
    const res = promoteModel(initialGateState(BASE), validCandidate({ falseDenials: 1 }));
    expect(res).toEqual({ ok: false, rejection: { _tag: "RegressionDetected", falseDenials: 1 } });
  });

  test("rejects when SAT proof is missing", () => {
    const res = promoteModel(initialGateState(BASE), validCandidate({ proofs: [] }));
    expect(res).toEqual({ ok: false, rejection: { _tag: "ProofMissing" } });
  });

  test("rejects when any safety invariant is SAT (counterexample found)", () => {
    const res = promoteModel(
      initialGateState(BASE),
      validCandidate({
        proofs: [{ invariant: "secret_plus_egress_never_allows", unsat: false, proofMs: 1.2, solver: "z3" }],
      }),
    );
    expect(res).toEqual({
      ok: false,
      rejection: { _tag: "ProofNotUnsat", invariant: "secret_plus_egress_never_allows" },
    });
  });
});
