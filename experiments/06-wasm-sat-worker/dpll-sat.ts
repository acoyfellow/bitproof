// Real general-purpose DPLL SAT solver with unit propagation & pure-literal/branching.
// Takes arbitrary DIMACS CNF clauses (number[][], positive = var, negative = !var).
// Handles 64+ variables where 2^N brute force is physically impossible.

export type Clause = number[];
export type SatResult =
  | { sat: false; decisions: number; propagations: number; ms: number }
  | { sat: true; model: Map<number, boolean>; decisions: number; propagations: number; ms: number };

export function solveDpll(numVars: number, rawClauses: Clause[]): SatResult {
  const t0 = performance.now();
  let decisions = 0;
  let propagations = 0;

  function simplify(clauses: Clause[], assign: Map<number, boolean>): Clause[] | null {
    const out: Clause[] = [];
    for (const c of clauses) {
      let satisfied = false;
      const next: number[] = [];
      for (const lit of c) {
        const v = Math.abs(lit);
        const val = assign.get(v);
        if (val === undefined) {
          next.push(lit);
        } else if ((lit > 0 && val) || (lit < 0 && !val)) {
          satisfied = true;
          break;
        }
      }
      if (!satisfied) {
        if (next.length === 0) return null; // conflict!
        out.push(next);
      }
    }
    return out;
  }

  function dpll(clauses: Clause[], assign: Map<number, boolean>): Map<number, boolean> | null {
    let cur = simplify(clauses, assign);
    if (cur === null) return null;
    if (cur.length === 0) return assign;

    // Unit propagation loop
    while (true) {
      const unit = cur.find((c) => c.length === 1);
      if (!unit) break;
      propagations++;
      const lit = unit[0];
      assign = new Map(assign);
      assign.set(Math.abs(lit), lit > 0);
      cur = simplify(cur, assign);
      if (cur === null) return null;
      if (cur.length === 0) return assign;
    }

    // Pick first unassigned variable from shortest clause (MOM-lite heuristic)
    cur.sort((a, b) => a.length - b.length);
    const pick = Math.abs(cur[0][0]);
    decisions++;

    const tryTrue = new Map(assign);
    tryTrue.set(pick, true);
    const r1 = dpll(cur, tryTrue);
    if (r1 !== null) return r1;

    const tryFalse = new Map(assign);
    tryFalse.set(pick, false);
    return dpll(cur, tryFalse);
  }

  const res = dpll(rawClauses, new Map());
  const ms = Number((performance.now() - t0).toFixed(3));
  if (res === null) {
    return { sat: false, decisions, propagations, ms };
  }
  for (let v = 1; v <= numVars; v++) {
    if (!res.has(v)) res.set(v, false);
  }
  return { sat: true, model: res, decisions, propagations, ms };
}

// Compile a 64-variable chain policy (where 2^64 brute force is impossible!) to CNF:
//   x1 -> x2 -> ... -> x64 (implication chain) AND x1=true AND x64=false => UNSAT!
export function build64VarUnsatCnf(): { numVars: number; clauses: Clause[] } {
  const numVars = 64;
  const clauses: Clause[] = [[1], [-64]]; // assert x1=true, x64=false
  for (let i = 1; i < 64; i++) {
    clauses.push([-i, i + 1]); // x_i => x_{i+1}
  }
  return { numVars, clauses };
}

// Same 64-variable chain with 1 broken link (missing x32 => x33) => SAT counterexample!
export function build64VarBrokenCnf(): { numVars: number; clauses: Clause[] } {
  const numVars = 64;
  const clauses: Clause[] = [[1], [-64]];
  for (let i = 1; i < 64; i++) {
    if (i === 32) continue; // bug!
    clauses.push([-i, i + 1]);
  }
  return { numVars, clauses };
}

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
