// createGuard: the runtime primitive. Named capabilities in, verdict + 8-byte state out.
//
// - `deny` rules compile to a WebAssembly guard. Each rule is proven with DPLL,
//   every opcode is checked, and the module is compared to the policy on all 256 inputs.
// - `denyAfter` rules use 8 bytes of state: the capability masks of the last 8 allowed calls.
//   They run in plain JS and are tested against a reference implementation, not SAT-proven.
import { compilePolicyToWasm, provePolicyWithDpll, type PolicySpec } from "./compiler.ts";
import { verifyWasmInstructions } from "./verify.ts";

export interface GuardPolicy {
  /** Block a single call that uses ALL of these capabilities. */
  deny?: Record<string, string[]>;
  /** Block a call that uses `then` if `first` was used in this call or one of the last 8 allowed calls. */
  denyAfter?: Record<string, { first: string; then: string }>;
}

/** 8 bytes: capability masks of the last 8 allowed calls, packed in two int32s. JSON-safe. */
export type GuardState = [hi: number, lo: number];

export interface Verdict {
  allow: boolean;
  /** Name of the rule that blocked the call, or null. */
  rule: string | null;
  /** State to store for the next call. Unchanged when the call is blocked. */
  state: GuardState;
}

export interface GuardProof {
  rules: number;
  unsat: boolean;
  wasmBytes: number;
  opcodes: number;
  violations: number;
  wrongOf256: number;
}

export interface Guard {
  capabilities: readonly string[];
  wasm: Uint8Array;
  proof: GuardProof;
  initial(): GuardState;
  check(state: GuardState | null | undefined, uses: readonly string[]): Verdict;
}

export interface GuardOptions {
  /**
   * A precompiled WebAssembly.Module of `guard.wasm` (from `bitproof build`).
   * Required on Cloudflare Workers, which forbid compiling WebAssembly at runtime.
   * It is checked against the policy on all 256 inputs before use.
   */
  module?: WebAssembly.Module;
}

const MAX_CAPS = 8; // one byte per call in the 8-byte history

function collectCapabilities(policy: GuardPolicy): string[] {
  const caps: string[] = [];
  const add = (c: string) => {
    if (typeof c !== "string" || c.length === 0) throw new TypeError(`bitproof: bad capability name ${JSON.stringify(c)}`);
    if (!caps.includes(c)) caps.push(c);
  };
  for (const list of Object.values(policy.deny ?? {})) {
    if (!Array.isArray(list) || list.length === 0) throw new TypeError("bitproof: each deny rule needs at least one capability");
    list.forEach(add);
  }
  for (const r of Object.values(policy.denyAfter ?? {})) {
    add(r.first);
    add(r.then);
  }
  if (caps.length === 0) throw new TypeError("bitproof: policy has no rules");
  if (caps.length > MAX_CAPS) throw new RangeError(`bitproof: ${caps.length} capabilities; the limit is ${MAX_CAPS}`);
  return caps;
}

export function createGuard(policy: GuardPolicy, options: GuardOptions = {}): Guard {
  const capabilities = collectCapabilities(policy);
  const bit = new Map(capabilities.map((c, i) => [c, i]));

  const denyRules = Object.entries(policy.deny ?? {}).map(([name, list]) => ({
    name,
    mask: list.reduce((m, c) => m | (1 << bit.get(c)!), 0),
  }));
  const afterRules = Object.entries(policy.denyAfter ?? {}).map(([name, r]) => ({
    name,
    first: 1 << bit.get(r.first)!,
    then: 1 << bit.get(r.then)!,
  }));

  const spec: PolicySpec = {
    name: "guard",
    numBits: capabilities.length,
    rules: Object.entries(policy.deny ?? {}).map(([name, list]) => ({
      name,
      requiredBits: list.map((c) => bit.get(c)!),
    })),
  };

  const wasm = compilePolicyToWasm(spec);
  const proof = provePolicyWithDpll(spec);
  if (!proof.all_unsat) throw new Error("bitproof: DPLL found an input that slips past a deny rule");
  const v = verifyWasmInstructions(wasm);
  if (!v.valid || v.violations !== 0) throw new Error(`bitproof: wasm opcode check failed (${v.reason ?? "violation"})`);

  const module = options.module ?? new WebAssembly.Module(wasm);
  const run = new WebAssembly.Instance(module).exports.guard as (m: number) => number;

  let wrongOf256 = 0;
  for (let m = 0; m < 256; m++) {
    const expect = denyRules.some((r) => (m & r.mask) === r.mask) ? 1 : 0;
    if (run(m) !== expect) wrongOf256++;
  }
  if (wrongOf256 !== 0) throw new Error(`bitproof: wasm module disagrees with the policy on ${wrongOf256}/256 inputs`);

  const toMask = (uses: readonly string[]) => {
    let m = 0;
    for (const c of uses) {
      const b = bit.get(c);
      if (b === undefined) throw new TypeError(`bitproof: unknown capability "${c}" (known: ${capabilities.join(", ")})`);
      m |= 1 << b;
    }
    return m;
  };

  return {
    capabilities,
    wasm,
    proof: {
      rules: spec.rules.length,
      unsat: proof.all_unsat,
      wasmBytes: wasm.length,
      opcodes: v.slotsChecked,
      violations: v.violations,
      wrongOf256,
    },
    initial: () => [0, 0],
    check(state, uses) {
      const [hi, lo] = state ?? [0, 0];
      const mask = toMask(uses);

      if (run(mask) === 1) {
        const r = denyRules.find((r) => (mask & r.mask) === r.mask)!;
        return { allow: false, rule: r.name, state: [hi, lo] };
      }

      if (afterRules.length) {
        let seen = mask;
        for (let sh = 0; sh < 32; sh += 8) seen |= ((hi >>> sh) | (lo >>> sh)) & 0xff;
        for (const r of afterRules) {
          if (mask & r.then && seen & r.first) return { allow: false, rule: r.name, state: [hi, lo] };
        }
      }

      return { allow: true, rule: null, state: [((hi << 8) | (lo >>> 24)) | 0, ((lo << 8) | mask) | 0] };
    },
  };
}
