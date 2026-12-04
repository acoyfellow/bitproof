import { expect, test } from "bun:test";
import { compileCompact, compactStep, proveEquivalence } from "../../experiments/22-compact-guard/run.ts";
import { createGuard } from "../../src/index.ts";
import policy from "../../demo/policy.json";

test("022: 256 B table + 1 B state is equivalent to 8-call history in every reachable state", () => {
  const c = compileCompact(policy);
  expect(c.table.length).toBe(256);
  expect(c.stateBits).toBe(8);
  const eq = proveEquivalence(policy, c);
  expect(eq).toMatchObject({ reachablePairs: 65536, transitions: 16777216, mismatches: 0, absConflicts: 0 });
});

test("022: compact step agrees with createGuard on random call sequences", () => {
  const c = compileCompact(policy);
  const g = createGuard(policy);
  let seed = 9, bad = 0;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) >>> 16) & 0xff;
  for (let run = 0; run < 3000; run++) {
    let gs = g.initial(), cs = 0;
    for (let i = 0; i < 20; i++) {
      const m = rnd() & rnd();
      const v = g.check(gs, c.capabilities.filter((_, b) => m & (1 << b)));
      const w = compactStep(c.table, 2, cs, m);
      if (v.allow === w.block) bad++;
      if (v.allow) gs = v.state;
      if (!w.block) cs = w.state;
    }
  }
  expect(bad).toBe(0);
});
