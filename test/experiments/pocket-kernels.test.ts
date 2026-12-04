import { expect, test } from "bun:test";
import fs from "node:fs";
import { buildKernel, proveAllAdapters, emitC } from "../../experiments/23-kernel-adapter/run.ts";

const dir = new URL("../../experiments/24-pocket-gateway/", import.meta.url);
for (const [name, P, transitions] of [["dns", "DK", 68419584], ["http", "HK", 524288]] as const) {
  test(`024/025: ${name} kernel proven for every adapter and matches the flashed header`, () => {
    const policy = JSON.parse(fs.readFileSync(new URL(`${name}-policy.json`, dir), "utf8"));
    const k = buildKernel(policy);
    expect(proveAllAdapters(policy, k)).toMatchObject({ adapters: 8, transitions, mismatches: 0, absConflicts: 0 });
    expect(emitC(k, P)).toBe(fs.readFileSync(new URL(`${P.toLowerCase()}_kernel.h`, dir), "utf8"));
  }, 60_000);
}
