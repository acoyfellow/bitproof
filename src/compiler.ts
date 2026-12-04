import { solveDpll, type Clause } from "./dpll.ts";

export interface ForbiddenRule {
  name: string;
  requiredBits: number[]; // bit indices (0..30) that must ALL be 1 to trigger BLOCK
}

export interface PolicySpec {
  name: string;
  numBits: number;
  rules: ForbiddenRule[];
}

function encodeUnsignedLeb128(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function encodeSignedLeb128(v: number): number[] {
  const out: number[] = [];
  let more = true;
  let n = v | 0;
  while (more) {
    let b = n & 0x7f;
    n >>= 7;
    if ((n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function section(id: number, payload: number[]): number[] {
  return [id, ...encodeUnsignedLeb128(payload.length), ...payload];
}

// Compile PolicySpec into a standalone WebAssembly binary exporting `guard(i32) -> i32`:
// For each rule with mask M: ((x & M) == M), OR-ed across all rules.
export function compilePolicyToWasm(spec: PolicySpec): Uint8Array {
  const body: number[] = [0x00]; // 0 local declarations

  if (spec.rules.length === 0) {
    body.push(0x41, 0x00); // i32.const 0
  } else {
    spec.rules.forEach((rule, idx) => {
      let mask = 0;
      for (const bit of rule.requiredBits) mask |= 1 << bit;
      // local.get 0; i32.const mask; i32.and; i32.const mask; i32.eq
      body.push(0x20, 0x00);
      body.push(0x41, ...encodeSignedLeb128(mask));
      body.push(0x71); // i32.and
      body.push(0x41, ...encodeSignedLeb128(mask));
      body.push(0x46); // i32.eq
      if (idx > 0) body.push(0x72); // i32.or
    });
  }
  body.push(0x0b); // end

  const typeSec = section(0x01, [0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f]);
  const funcSec = section(0x03, [0x01, 0x00]);
  const nameBytes = Array.from(new TextEncoder().encode("guard"));
  const exportSec = section(0x07, [0x01, nameBytes.length, ...nameBytes, 0x00, 0x00]);
  const codeSec = section(0x0a, [0x01, ...encodeUnsignedLeb128(body.length), ...body]);

  return new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...exportSec, ...codeSec]);
}

// Prove with DPLL that for EVERY rule R in the policy, there exists NO assignment
// where all requiredBits of R are true AND the compiled guard outputs 0 (ALLOW).
export function provePolicyWithDpll(spec: PolicySpec) {
  // Tseitin encoding of the compiled guard:
  // vars 1..numBits = input bits x_0..x_{numBits-1}
  // for each rule i: ruleVar_i <-> AND(x_b for b in requiredBits)
  // guardVar <-> OR(ruleVar_i)
  const baseClauses: Clause[] = [];
  const ruleVars: number[] = [];
  let nextVar = spec.numBits + 1;

  for (const r of spec.rules) {
    const rv = nextVar++;
    ruleVars.push(rv);
    const lits = r.requiredBits.map((b) => b + 1);
    // rv => each lit: (-rv OR lit)
    for (const l of lits) baseClauses.push([-rv, l]);
    // (all lits) => rv: (rv OR -l1 OR -l2 ...)
    baseClauses.push([rv, ...lits.map((l) => -l)]);
  }

  const guardVar = nextVar++;
  // guardVar => OR(ruleVars): (-guardVar OR r1 OR r2 ...)
  baseClauses.push([-guardVar, ...ruleVars]);
  // each ruleVar => guardVar: (-ri OR guardVar)
  for (const rv of ruleVars) baseClauses.push([-rv, guardVar]);

  // Verify each rule invariant: assert (all requiredBits = true) AND (guardVar = false) => must be UNSAT!
  const proofs = spec.rules.map((r) => {
    const query: Clause[] = [...baseClauses, [-guardVar], ...r.requiredBits.map((b) => [b + 1])];
    const res = solveDpll(guardVar, query);
    return { rule: r.name, unsat: !res.sat, ms: res.ms, propagations: res.propagations };
  });

  return {
    all_unsat: proofs.every((p) => p.unsat),
    total_vars: guardVar,
    total_clauses: baseClauses.length,
    proofs,
  };
}
