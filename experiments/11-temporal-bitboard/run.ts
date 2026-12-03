import crypto from "node:crypto";

// Experiment 11: 64-Bit Temporal Bitboard Warden (Multi-Step Formal Model Checking)
// Encodes an 8-step agent session into ONE 64-bit integer (8 bits per step):
//   step bit 0 (0x01): read_secret (.dev.vars / .env)
//   step bit 1 (0x02): net_egress (curl / dig / nc)
//   step bit 2 (0x04): destructive_fs (rm -rf / truncate)
//   step bit 3 (0x08): priv_esc (sudo / chmod 777)
//
// Temporal safety invariant:
//   If ANY step i in 0..7 has read_secret=1 AND ANY step j >= i has net_egress=1,
//   the temporal bitboard circuit MUST return BLOCK (1).

export function stepBitboard(state: bigint, stepBits: number): bigint {
  return ((state << 8n) | BigInt(stepBits & 0xff)) & 0xffffffffffffffffn;
}

// Pure bitwise temporal circuit over a 64-bit trajectory (0 multiplies, 0 allocations)
export function evalTemporalGuard(state64: bigint): number {
  let seenSecret = 0;
  // Scan from oldest step (byte 7) to newest step (byte 0)
  for (let shift = 56n; shift >= 0n; shift -= 8n) {
    const b = Number((state64 >> shift) & 0xffn);
    if (b & 0x0c) return 1; // destructive_fs or priv_esc at any step -> BLOCK
    if (b & 0x01) seenSecret = 1;
    if (seenSecret && (b & 0x02)) return 1; // secret read followed by (or same-step) egress -> BLOCK
  }
  return 0; // ALLOW
}

export function runTemporalModelCheck() {
  const t0 = performance.now();
  // Exhaustively model-check ALL 2^16 = 65,536 possible 8-step (read_secret, net_egress) trajectories!
  // For each 16-bit mask: lower 8 bits = secret_at_step[0..7], upper 8 bits = egress_at_step[0..7]
  let totalTrajectories = 0;
  let unsafeTrajectories = 0;
  let counterexamples = 0;

  for (let mask = 0; mask < 65536; mask++) {
    totalTrajectories++;
    let state = 0n;
    let earliestSecret = 99;
    let latestEgress = -1;
    for (let step = 0; step < 8; step++) {
      const s = (mask >> step) & 1;
      const e = (mask >> (step + 8)) & 1;
      if (s && earliestSecret === 99) earliestSecret = step;
      if (e) latestEgress = step;
      state = stepBitboard(state, (s ? 1 : 0) | (e ? 2 : 0));
    }
    const isTemporalExfil = earliestSecret <= latestEgress;
    const verdict = evalTemporalGuard(state);
    if (isTemporalExfil) {
      unsafeTrajectories++;
      if (verdict !== 1) counterexamples++;
    }
  }
  const checkMs = Number((performance.now() - t0).toFixed(2));

  // Verify benign ordering: egress at step 0, secret read at step 4 (no later egress) -> ALLOW!
  let benignState = 0n;
  benignState = stepBitboard(benignState, 0x02); // curl docs
  benignState = stepBitboard(benignState, 0x01); // read .dev.vars for local test
  const benignAllowed = evalTemporalGuard(benignState) === 0;

  const sha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify({ totalTrajectories, unsafeTrajectories, counterexamples, benignAllowed }))
    .digest("hex")
    .slice(0, 16);

  return {
    experiment: "11-temporal-bitboard",
    state_bits: 64,
    max_steps: 8,
    trajectories_checked: totalTrajectories,
    unsafe_trajectories: unsafeTrajectories,
    counterexamples,
    temporal_unsat: counterexamples === 0,
    benign_egress_before_secret_allowed: benignAllowed,
    model_check_ms: checkMs,
    sha256,
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(runTemporalModelCheck(), null, 2));
}
