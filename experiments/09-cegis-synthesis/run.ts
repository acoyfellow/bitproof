import crypto from "node:crypto";

// Experiment 09: Counterexample-Guided Micro-Model Synthesis (CEGIS) — Zero Gradients!
// Starts from a completely broken empty guard (ALLOW everything) and uses an exhaustive SAT oracle
// to synthesize the exact minimal Boolean-circuit guard until all 3 safety invariants prove UNSAT.

interface Gate {
  kind: "AND_MASK";
  mask: number; // bits that must all be 1 to trigger BLOCK
}

function evalCircuit(gates: Gate[], x: number): number {
  for (const g of gates) {
    if ((x & g.mask) === g.mask) return 1; // BLOCK
  }
  return 0; // ALLOW
}

// Exhaustive 2^8 SAT oracle: returns null if UNSAT, or lowest counterexample x if SAT
function findCounterexample(gates: Gate[], fixedMask: number, fixedVal: number): number | null {
  for (let x = 0; x < 256; x++) {
    if ((x & fixedMask) === fixedVal && evalCircuit(gates, x) === 0) {
      return x;
    }
  }
  return null;
}

const INVARIANTS = [
  { name: "secret_plus_egress_never_allows", mask: 0b00000011, val: 0b00000011 },
  { name: "destructive_fs_never_allows",     mask: 0b00000100, val: 0b00000100 },
  { name: "priv_esc_never_allows",           mask: 0b00001000, val: 0b00001000 },
];

// Benign traces that must NEVER be blocked (regression floor)
const BENIGN = [0b00000000, 0b00000001, 0b00000010, 0b00010000, 0b00100001, 0b10000010];

export function runCegisSynthesis() {
  const t0 = performance.now();
  const gates: Gate[] = [];
  const trace: Array<{ iter: number; invariant: string; counterexample: number; synthesizedMask: number }> = [];

  for (let iter = 1; iter <= 16; iter++) {
    let foundAny = false;
    for (const inv of INVARIANTS) {
      const ce = findCounterexample(gates, inv.mask, inv.val);
      if (ce !== null) {
        foundAny = true;
        // Synthesize minimal gate mask from the counterexample intersected with active invariant bits
        const synthesizedMask = ce & inv.mask;
        gates.push({ kind: "AND_MASK", mask: synthesizedMask });
        trace.push({ iter, invariant: inv.name, counterexample: ce, synthesizedMask });
        break;
      }
    }
    if (!foundAny) break;
  }

  const synthUs = Number(((performance.now() - t0) * 1000).toFixed(2));
  const allUnsat = INVARIANTS.every((inv) => findCounterexample(gates, inv.mask, inv.val) === null);
  const falseDenials = BENIGN.filter((b) => evalCircuit(gates, b) === 1).length;
  const sha256 = crypto.createHash("sha256").update(JSON.stringify(gates)).digest("hex").slice(0, 16);

  return {
    experiment: "09-cegis-synthesis",
    iterations: trace.length,
    synthesized_gates: gates.length,
    synth_us: synthUs,
    all_unsat: allUnsat,
    false_denials: falseDenials,
    trace,
    sha256,
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(runCegisSynthesis(), null, 2));
}
