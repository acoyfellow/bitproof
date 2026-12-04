import { describe, expect, test } from "bun:test";
import { createGuard, type GuardState } from "../src/index.ts";

const policy = {
  deny: { no_rm_rf: ["rm_rf"], no_ssh_archive: ["read_ssh", "archive"] },
  denyAfter: { no_secret_egress: { first: "read_secret", then: "net_egress" } },
};

describe("createGuard", () => {
  test("proves, checks opcodes and matches policy on all 256 inputs", () => {
    const g = createGuard(policy);
    expect(g.proof).toMatchObject({ rules: 2, unsat: true, violations: 0, wrongOf256: 0 });
    expect(g.capabilities).toEqual(["rm_rf", "read_ssh", "archive", "read_secret", "net_egress"]);
  });

  test("blocks egress after a secret read, allows egress before it", () => {
    const g = createGuard(policy);
    let s = g.initial();
    for (const uses of [["net_egress"], ["read_secret"]]) {
      const v = g.check(s, uses);
      expect(v.allow).toBe(true);
      s = v.state;
    }
    const v = g.check(s, ["net_egress"]);
    expect(v).toMatchObject({ allow: false, rule: "no_secret_egress" });
    expect(v.state).toEqual(s); // blocked calls do not change state
  });

  test("single-call deny rules come from the wasm guard", () => {
    const g = createGuard(policy);
    expect(g.check(null, ["read_ssh", "archive"]).rule).toBe("no_ssh_archive");
    expect(g.check(null, ["read_ssh"]).allow).toBe(true);
    expect(g.check(null, ["rm_rf"]).rule).toBe("no_rm_rf");
  });

  test("history window is exactly 8 allowed calls", () => {
    const g = createGuard({ denyAfter: { x: { first: "a", then: "b" } }, deny: { z: ["c"] } });
    let s = g.check(null, ["a"]).state;
    for (let i = 0; i < 7; i++) s = g.check(s, []).state;
    expect(g.check(s, ["b"]).allow).toBe(false); // "a" is 8th most recent
    s = g.check(s, []).state;
    expect(g.check(s, ["b"]).allow).toBe(true); // "a" fell out of the window
  });

  test("matches a reference model on 20,000 random call sequences", () => {
    const g = createGuard(policy);
    const caps = g.capabilities;
    let seed = 7;
    const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) >>> 16) / 65536;
    let mismatches = 0;
    for (let run = 0; run < 2000; run++) {
      let s: GuardState = g.initial();
      const hist: string[][] = [];
      for (let step = 0; step < 10; step++) {
        const uses = caps.filter(() => rnd() < 0.25);
        const has = (c: string) => uses.includes(c);
        const recent = hist.slice(-8).flat();
        const ref =
          has("rm_rf") || (has("read_ssh") && has("archive"))
            ? false
            : !(has("net_egress") && (has("read_secret") || recent.includes("read_secret")));
        const v = g.check(s, uses);
        if (v.allow !== ref) mismatches++;
        if (v.allow) { s = v.state; hist.push(uses); }
      }
    }
    expect(mismatches).toBe(0);
  });

  test("rejects unknown capabilities and too many capabilities", () => {
    const g = createGuard(policy);
    expect(() => g.check(null, ["net_egres"])).toThrow(/unknown capability/);
    const big = Object.fromEntries(Array.from({ length: 9 }, (_, i) => [`r${i}`, [`c${i}`]]));
    expect(() => createGuard({ deny: big })).toThrow(/limit is 8/);
  });

  test("rejects a module that does not match the policy", () => {
    const other = createGuard({ deny: { only: ["rm_rf"] } });
    expect(() => createGuard(policy, { module: new WebAssembly.Module(other.wasm) })).toThrow(/disagrees/);
  });
});
