import { describe, expect, test } from "bun:test";
import { build64VarBrokenCnf, build64VarUnsatCnf, solveDpll } from "../../experiments/06-wasm-sat-worker/dpll-sat.ts";

describe("06-dpll-64var-sat (general DPLL on 2^64 search space)", () => {
  test("proves 64-variable implication chain UNSAT via unit propagation", () => {
    const cnf = build64VarUnsatCnf();
    const res = solveDpll(cnf.numVars, cnf.clauses);
    expect(res.sat).toBe(false);
    expect(res.propagations).toBeGreaterThanOrEqual(64);
  });

  test("finds exact SAT counterexample (x32=true, x33=false) when link 32->33 is broken", () => {
    const cnf = build64VarBrokenCnf();
    const res = solveDpll(cnf.numVars, cnf.clauses);
    expect(res.sat).toBe(true);
    if (res.sat) {
      expect(res.model.get(32)).toBe(true);
      expect(res.model.get(33)).toBe(false);
    }
  });
});
