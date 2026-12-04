import { expect, test } from "bun:test";
import { buildKernel, kernelStep, proveAllAdapters } from "../../experiments/23-kernel-adapter/run.ts";
import policy from "../../demo/policy.json";

test("023: frozen kernel + 1-byte adapter matches the reference for all 32 rule subsets", () => {
  const k = buildKernel(policy);
  expect(k.SEEN.length + k.R.length + k.N.length).toBe(1429);
  const p = proveAllAdapters(policy, k);
  expect(p).toMatchObject({ adapters: 32, transitions: 536870912, mismatches: 0, absConflicts: 0, maxReachableHistories: 65536 });
}, 120_000);

test("023: adapter 0x17 lets secret egress through, 0x1f blocks it", () => {
  const k = buildKernel(policy);
  const s = kernelStep(k, 0x1f, 0, 0x10).next; // read_secret
  expect(kernelStep(k, 0x1f, s, 0x20).blocked).not.toBe(0);
  expect(kernelStep(k, 0x17, s, 0x20).blocked).toBe(0);
});
