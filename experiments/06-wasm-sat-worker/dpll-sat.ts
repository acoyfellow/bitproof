export * from "../../src/dpll.ts";
import { build64VarBrokenCnf, build64VarUnsatCnf, solveDpll } from "../../src/dpll.ts";

if (import.meta.main) {
  const unsatCnf = build64VarUnsatCnf();
  const brokenCnf = build64VarBrokenCnf();
  const rUnsat = solveDpll(unsatCnf.numVars, unsatCnf.clauses);
  const rSat = solveDpll(brokenCnf.numVars, brokenCnf.clauses);
  console.log(
    JSON.stringify(
      {
        solver: "dpll-unit-prop",
        vars: 64,
        search_space: "2^64 (1.84e19)",
        valid_policy_unsat: { sat: rUnsat.sat, propagations: rUnsat.propagations, decisions: rUnsat.decisions, ms: rUnsat.ms },
        broken_policy_sat: {
          sat: rSat.sat,
          propagations: rSat.propagations,
          decisions: rSat.decisions,
          ms: rSat.ms,
          counterexample_x32: rSat.sat ? rSat.model.get(32) : null,
          counterexample_x33: rSat.sat ? rSat.model.get(33) : null,
        },
      },
      null,
      2,
    ),
  );
}
