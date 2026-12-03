import { describe, expect, test } from "bun:test";
import { runCapabilityHostImports } from "../../experiments/18-capability-host-imports/run.ts";

describe("18-capability-host-imports (Rivet agentOS host imports + bitproof temporal bitboard)", () => {
  test("blocks both red-team Round-2 bypasses (ruby Dir.glob & eval|rev) with EPERM and 0 false denials", async () => {
    const r = await runCapabilityHostImports();
    expect(r.guest_wasm_bytes).toBe(115);
    expect(r.redteam_ruby_glob_rc).toBe(-1);
    expect(r.redteam_eval_rev_rc).toBe(-1);
    expect(r.benign_egress_before_secret_rc).toBe(0);
    expect(r.benign_normal_file_egress_rc).toBe(0);
    expect(r.all_redteam_bypasses_blocked).toBe(true);
    expect(r.zero_false_denials).toBe(true);
  });
});
