// Experiment 22: shrink the guard and its state.
//
// createGuard keeps 8 bytes per session (last 8 call masks) and runs deny rules in wasm.
// Here the same policy compiles to:
//   - one 256-byte table R[mask]: bit 7 = deny, bits 0..2 = which "first" caps this call needs unseen,
//     bits 3..5 = which "first" caps this call uses
//   - per session, one 4-bit age per distinct "first" capability (k <= 2 -> 1 byte)
// We prove the compact machine gives the same verdict as the 8-call history in every reachable
// state, for every input mask (exhaustive product-automaton search, not sampling).
import { createGuard, type GuardPolicy } from "../../src/index.ts";

export interface CompactGuard {
  capabilities: string[];
  firsts: string[]; // distinct `first` capabilities, k <= 3
  table: Uint8Array; // 256 bytes
  stateBits: number; // 4 * k
}

const WINDOW = 8;

export function compileCompact(policy: GuardPolicy): CompactGuard {
  const g = createGuard(policy); // reuse validation + proof of deny rules
  const caps = [...g.capabilities];
  const bit = new Map(caps.map((c, i) => [c, i]));
  const after = Object.values(policy.denyAfter ?? {});
  const firsts = [...new Set(after.map((r) => r.first))];
  if (firsts.length > 3) throw new RangeError("compact guard supports at most 3 distinct `first` capabilities");
  const fi = new Map(firsts.map((c, i) => [c, i]));
  const deny = Object.values(policy.deny ?? {}).map((l) => l.reduce((m, c) => m | (1 << bit.get(c)!), 0));

  const table = new Uint8Array(256);
  for (let m = 0; m < 256; m++) {
    let e = 0;
    if (deny.some((d) => (m & d) === d)) e |= 0x80;
    for (const r of after) if (m & (1 << bit.get(r.then)!)) e |= 1 << fi.get(r.first)!; // needs
    for (const f of firsts) if (m & (1 << bit.get(f)!)) e |= 1 << (3 + fi.get(f)!); // uses
    table[m] = e;
  }
  return { capabilities: caps, firsts, table, stateBits: 4 * firsts.length };
}

/** One call. state = packed 4-bit ages (0 = not in window, 1..8 = allowed calls ago). */
export function compactStep(t: Uint8Array, k: number, state: number, mask: number): { block: boolean; state: number } {
  const e = t[mask];
  if (e & 0x80) return { block: true, state };
  const uses = (e >> 3) & 7;
  let seen = uses;
  for (let i = 0; i < k; i++) if ((state >> (4 * i)) & 0xf) seen |= 1 << i;
  if (e & 7 & seen) return { block: true, state };
  let ns = 0;
  for (let i = 0; i < k; i++) {
    let a = (state >> (4 * i)) & 0xf;
    a = uses & (1 << i) ? 1 : a === 0 ? 0 : a + 1 > WINDOW ? 0 : a + 1;
    ns |= a << (4 * i);
  }
  return { block: false, state: ns };
}

/**
 * Exhaustive equivalence: reference = last 8 allowed calls, projected onto the k `first` bits
 * (that is all createGuard's denyAfter verdict reads). BFS over every reachable
 * (reference, compact) pair x all 256 masks. Returns counts; mismatches must be 0.
 */
export function proveEquivalence(policy: GuardPolicy, c: CompactGuard) {
  const k = c.firsts.length;
  const bit = new Map(c.capabilities.map((x, i) => [x, i]));
  const deny = Object.values(policy.deny ?? {}).map((l) => l.reduce((m, x) => m | (1 << bit.get(x)!), 0));
  const after = Object.values(policy.denyAfter ?? {}).map((r) => ({ first: c.firsts.indexOf(r.first), then: 1 << bit.get(r.then)! }));
  const proj = (m: number) => c.firsts.reduce((p, f, i) => (m & (1 << bit.get(f)!) ? p | (1 << i) : p), 0);

  // reference state: 8 slots of k bits, newest in low bits
  const refStep = (h: number, mask: number) => {
    if (deny.some((d) => (mask & d) === d)) return { block: true, h };
    let seen = proj(mask);
    for (let s = 0; s < WINDOW; s++) seen |= (h >> (k * s)) & ((1 << k) - 1);
    for (const r of after) if (mask & r.then && seen & (1 << r.first)) return { block: true, h };
    const nh = ((h << k) | proj(mask)) & ((1 << (k * WINDOW)) - 1);
    return { block: false, h: nh };
  };

  const key = (h: number, s: number) => h * 4096 + s;
  const seenPairs = new Set<number>([key(0, 0)]);
  const queue: [number, number][] = [[0, 0]];
  const absOf = new Map<number, number>(); // reference h -> compact state (must be a function)
  let transitions = 0, mismatches = 0, absConflicts = 0;
  while (queue.length) {
    const [h, s] = queue.pop()!;
    const prev = absOf.get(h);
    if (prev === undefined) absOf.set(h, s);
    else if (prev !== s) absConflicts++;
    for (let m = 0; m < 256; m++) {
      transitions++;
      const a = refStep(h, m);
      const b = compactStep(c.table, k, s, m);
      if (a.block !== b.block) { mismatches++; continue; }
      if (!a.block) {
        const kk = key(a.h, b.state);
        if (!seenPairs.has(kk)) { seenPairs.add(kk); queue.push([a.h, b.state]); }
      }
    }
  }
  return { reachablePairs: seenPairs.size, transitions, mismatches, absConflicts };
}

/** C header for firmware: the exact table + constants. */
export function emitC(c: CompactGuard, name = "BP"): string {
  const rows: string[] = [];
  for (let i = 0; i < 256; i += 16) rows.push("  " + Array.from(c.table.slice(i, i + 16), (b) => `0x${b.toString(16).padStart(2, "0")}`).join(","));
  return `// generated by experiments/22-compact-guard. caps: ${c.capabilities.join(", ")}; firsts: ${c.firsts.join(", ")}\n#define ${name}_K ${c.firsts.length}\nstatic const uint8_t ${name}_TABLE[256] = {\n${rows.join(",\n")}\n};\n`;
}

if (import.meta.main) {
  const policy = (await Bun.file(new URL("../../demo/policy.json", import.meta.url)).json()) as GuardPolicy;
  const c = compileCompact(policy);
  const k = c.firsts.length;
  const eq = proveEquivalence(policy, c);

  // random cross-check against the real createGuard (full 8-byte state, all bits)
  const g = createGuard(policy);
  let seed = 42, cross = 0, crossMismatch = 0;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) >>> 16) & 0xff;
  for (let run = 0; run < 20000; run++) {
    let gs = g.initial(), cs = 0;
    for (let step = 0; step < 24; step++) {
      const m = rnd() & rnd(); // sparser masks
      const uses = c.capabilities.filter((_, i) => m & (1 << i));
      const v = g.check(gs, uses);
      const w = compactStep(c.table, k, cs, m);
      cross++;
      if (v.allow === w.block) crossMismatch++;
      if (v.allow) gs = v.state;
      if (!w.block) cs = w.state;
    }
  }

  // speed: 1,000,000 sessions x 1 byte, 8 steps each
  const N = 1_000_000;
  const states = new Uint8Array(N);
  const masks = new Uint8Array(64);
  for (let i = 0; i < 64; i++) masks[i] = rnd() & rnd();
  const t = c.table;
  const t0 = performance.now();
  let blocked = 0;
  for (let step = 0; step < 8; step++) {
    for (let id = 0; id < N; id++) {
      const r = compactStep(t, k, states[id], masks[(id + step) & 63]);
      if (r.block) blocked++; else states[id] = r.state;
    }
  }
  const ns = ((performance.now() - t0) * 1e6) / (8 * N);

  const out = {
    policy: "demo/policy.json",
    capabilities: c.capabilities.length,
    firsts: c.firsts,
    tableBytes: c.table.length,
    stateBytesPerSession: Math.ceil(c.stateBits / 8),
    equivalence: eq,
    crossCheckVsCreateGuard: { calls: cross, mismatches: crossMismatch },
    bun: { sessions: N, steps: 8 * N, nsPerStep: +ns.toFixed(1), stateBytes: N, blocked },
  };
  console.log(JSON.stringify(out, null, 2));
  await Bun.write(new URL("./bp_compact.h", import.meta.url), emitC(c));
}
