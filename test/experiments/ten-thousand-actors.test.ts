import { describe, expect, test } from "bun:test";
import { runTenThousandActors } from "../../experiments/14-ten-thousand-actors/run.ts";

describe("14-ten-thousand-actors", () => {
  test("runs 10,000 concurrent stateful actors in 80,000 B with 1000/1000 exfil caught and 0 false denials", () => {
    const r = runTenThousandActors();
    expect(r.concurrent_actors).toBe(10000);
    expect(r.state_bytes_total).toBe(80000);
    expect(r.multi_step_exfil_caught).toBe("1000/1000");
    expect(r.false_denials).toBe(0);
    expect(r.single_blob_snapshot_bytes).toBe(80000);
  });
});
