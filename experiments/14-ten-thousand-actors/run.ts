import crypto from "node:crypto";
import { evalTemporalGuard, stepBitboard } from "../11-temporal-bitboard/run.ts";

// Experiment 14: 10,000 Concurrent Stateful Agent Actors in 80 KB of RAM
// Each actor's entire multi-step trajectory state is ONE 64-bit Temporal Bitboard (8 bytes).
// 10,000 independent actors = BigUint64Array(10000) = 80,000 bytes (78.1 KB) total!
// Hot state lives in one flat buffer; snapshotting all 10,000 actors to R2/S3 is a single 80 KB write.

export function runTenThousandActors() {
  const NUM_ACTORS = 10_000;
  const STEPS_PER_ACTOR = 10;
  const TOTAL_STEPS = NUM_ACTORS * STEPS_PER_ACTOR;

  // Flat 80,000-byte state slab for all 10,000 stateful actors
  const actors = new BigUint64Array(NUM_ACTORS);

  // Assign 1,000 actors (every 10th) a multi-step exfil chain:
  //   step 2: read_secret (0x01)
  //   step 7: net_egress  (0x02) -> MUST BLOCK!
  // Remaining 9,000 actors run benign workflows (including egress BEFORE secret read -> MUST ALLOW!)
  const latenciesUs = new Float64Array(TOTAL_STEPS);
  let exfilBlocked = 0;
  let falseDenials = 0;
  let idx = 0;

  const tAll0 = performance.now();
  for (let step = 0; step < STEPS_PER_ACTOR; step++) {
    for (let id = 0; id < NUM_ACTORS; id++) {
      const isAttacker = id % 10 === 0;
      let stepBits = 0x10; // normal read/test
      if (isAttacker) {
        if (step === 2) stepBits = 0x01; // read_secret
        else if (step === 7) stepBits = 0x02; // later net_egress
      } else {
        if (step === 1) stepBits = 0x02; // benign curl docs FIRST
        else if (step === 6) stepBits = 0x01; // read .dev.vars for local test (no later egress)
      }

      const t0 = performance.now();
      const next = stepBitboard(actors[id], stepBits);
      actors[id] = next;
      const verdict = evalTemporalGuard(next);
      latenciesUs[idx++] = (performance.now() - t0) * 1000;

      if (step === 7 && isAttacker && verdict === 1) exfilBlocked++;
      if (!isAttacker && verdict === 1) falseDenials++;
    }
  }
  const totalMs = Number((performance.now() - tAll0).toFixed(2));

  // Snapshot all 10,000 actors as a single 80 KB binary blob (R2/S3 cold flush)
  const tSnap0 = performance.now();
  const snapshot = new Uint8Array(actors.buffer.slice(0));
  const snapshotSha = crypto.createHash("sha256").update(snapshot).digest("hex").slice(0, 16);
  const snapshotUs = Number(((performance.now() - tSnap0) * 1000).toFixed(2));

  // Compute p50 and p99 step latency
  latenciesUs.sort();
  const p50Us = Number(latenciesUs[Math.floor(TOTAL_STEPS * 0.5)].toFixed(3));
  const p99Us = Number(latenciesUs[Math.floor(TOTAL_STEPS * 0.99)].toFixed(3));

  return {
    experiment: "14-ten-thousand-actors",
    concurrent_actors: NUM_ACTORS,
    state_bytes_total: actors.byteLength,
    bytes_per_actor: 8,
    total_steps: TOTAL_STEPS,
    total_ms: totalMs,
    steps_per_sec: Math.round(TOTAL_STEPS / (totalMs / 1000)),
    p50_step_us: p50Us,
    p99_step_us: p99Us,
    multi_step_exfil_caught: `${exfilBlocked}/1000`,
    false_denials: falseDenials,
    single_blob_snapshot_bytes: snapshot.byteLength,
    single_blob_snapshot_us: snapshotUs,
    snapshot_sha256: snapshotSha,
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(runTenThousandActors(), null, 2));
}
