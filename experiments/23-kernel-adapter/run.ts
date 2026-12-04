// Experiment 23: frozen kernel + 1-byte rule adapter (LoRA-style layering for guards).
//
// The kernel is built once from a policy and never changes. It reports WHICH rules a call
// would trip. A 1-byte adapter selects which rules are enforced. Policy change = 1 store.
//
// Factored kernel (state = id 0..80 = a0 + 9*a1, ages of the 2 tracked `first` caps):
//   SEEN[id]          81 B   bit i = first-cap i is inside the 8-call window
//   R[seen<<8 | mask] 1024 B bits 0..5 = rules tripped, bits 6..7 = tracked caps this call uses
//   N[id*4 + uses]    324 B  next state when the call is allowed
// step: e = R[SEEN[s]<<8|m]; blocked = e & adapter & 0x3f; s' = blocked ? s : N[s*4 + (e>>6)]
//
// Proof: for EVERY adapter value (all 2^rules subsets), BFS over every reachable
// (8-call history, kernel state) pair x all 256 masks; verdicts must equal the reference.
import { createGuard, type GuardPolicy } from "../../src/index.ts";

const WINDOW = 8;

export interface Kernel {
  capabilities: string[];
  rules: string[]; // bit i of adapter = rules[i]
  firsts: string[];
  SEEN: Uint8Array;
  R: Uint8Array;
  N: Uint8Array;
}

export function buildKernel(policy: GuardPolicy): Kernel {
  const caps = [...createGuard(policy).capabilities];
  const bit = new Map(caps.map((c, i) => [c, i]));
  const deny = Object.entries(policy.deny ?? {}).map(([name, l]) => ({ name, mask: l.reduce((m, c) => m | (1 << bit.get(c)!), 0) }));
  const after = Object.entries(policy.denyAfter ?? {}).map(([name, r]) => ({ name, first: r.first, then: 1 << bit.get(r.then)! }));
  const firsts = [...new Set(after.map((r) => r.first))];
  const rules = [...deny.map((d) => d.name), ...after.map((a) => a.name)];
  if (rules.length > 6) throw new RangeError("kernel supports at most 6 rules");
  if (firsts.length > 2) throw new RangeError("kernel supports at most 2 tracked `first` capabilities");
  const fbit = firsts.map((f) => 1 << bit.get(f)!);

  const SEEN = new Uint8Array(81);
  const N = new Uint8Array(81 * 4);
  for (let id = 0; id < 81; id++) {
    const a = [id % 9, Math.floor(id / 9)];
    SEEN[id] = (a[0] ? 1 : 0) | (a[1] ? 2 : 0);
    for (let u = 0; u < 4; u++) {
      const n = a.map((x, i) => (u & (1 << i) ? 1 : x === 0 || x >= WINDOW ? 0 : x + 1));
      N[id * 4 + u] = n[0] + 9 * n[1];
    }
  }
  const R = new Uint8Array(4 * 256);
  for (let seen = 0; seen < 4; seen++) for (let m = 0; m < 256; m++) {
    let uses = 0;
    fbit.forEach((fb, i) => { if (m & fb) uses |= 1 << i; });
    let e = 0;
    deny.forEach((d, i) => { if ((m & d.mask) === d.mask) e |= 1 << i; });
    const inWindow = seen | uses;
    after.forEach((r, j) => { if (m & r.then && inWindow & (1 << firsts.indexOf(r.first))) e |= 1 << (deny.length + j); });
    R[(seen << 8) | m] = e | (uses << 6);
  }
  return { capabilities: caps, rules, firsts, SEEN, R, N };
}

export function kernelStep(k: Kernel, adapter: number, s: number, m: number) {
  const e = k.R[(k.SEEN[s] << 8) | m];
  const blocked = e & adapter & 0x3f;
  return { blocked, next: blocked ? s : k.N[s * 4 + (e >> 6)] };
}

/** Reference: last 8 allowed calls projected onto tracked caps; rules from the policy, filtered by adapter. */
export function proveAllAdapters(policy: GuardPolicy, k: Kernel) {
  const bit = new Map(k.capabilities.map((c, i) => [c, i]));
  const deny = Object.values(policy.deny ?? {}).map((l) => l.reduce((m, c) => m | (1 << bit.get(c)!), 0));
  const after = Object.values(policy.denyAfter ?? {}).map((r) => ({ f: k.firsts.indexOf(r.first), then: 1 << bit.get(r.then)! }));
  const kf = k.firsts.length;
  const proj = (m: number) => k.firsts.reduce((p, f, i) => (m & (1 << bit.get(f)!) ? p | (1 << i) : p), 0);
  const HMASK = (1 << (kf * WINDOW)) - 1;
  const proj256 = new Uint8Array(256).map((_, m) => proj(m));

  let transitions = 0, mismatches = 0, absConflicts = 0, maxReachable = 0;
  const adapters = 1 << k.rules.length;
  for (let A = 0; A < adapters; A++) {
    const sOf = new Int16Array(HMASK + 1).fill(-1);
    const queue = new Int32Array(HMASK + 1);
    let qh = 0, qt = 0;
    sOf[0] = 0; queue[qt++] = 0;
    while (qh < qt) {
      const h = queue[qh++], s = sOf[h];
      let seenHist = 0;
      for (let t = 0; t < WINDOW; t++) seenHist |= (h >> (kf * t)) & ((1 << kf) - 1);
      for (let m = 0; m < 256; m++) {
        transitions++;
        const pm = proj256[m], seen = seenHist | pm;
        let refBlock = false;
        for (let i = 0; i < deny.length && !refBlock; i++) if (A & (1 << i) && (m & deny[i]) === deny[i]) refBlock = true;
        for (let j = 0; j < after.length && !refBlock; j++) if (A & (1 << (deny.length + j)) && m & after[j].then && seen & (1 << after[j].f)) refBlock = true;
        const r = kernelStep(k, A, s, m);
        if (refBlock !== (r.blocked !== 0)) { mismatches++; continue; }
        if (refBlock) continue;
        const nh = ((h << kf) | pm) & HMASK;
        if (sOf[nh] === -1) { sOf[nh] = r.next; queue[qt++] = nh; }
        else if (sOf[nh] !== r.next) absConflicts++;
      }
    }
    if (qt > maxReachable) maxReachable = qt;
  }
  return { adapters, transitions, mismatches, absConflicts, maxReachableHistories: maxReachable };
}

export function emitC(k: Kernel, P = "BK"): string {
  const arr = (name: string, a: Uint8Array) => {
    const rows: string[] = [];
    for (let i = 0; i < a.length; i += 16) rows.push("  " + Array.from(a.slice(i, i + 16), (b) => `0x${b.toString(16).padStart(2, "0")}`).join(","));
    return `static const uint8_t ${name}[${a.length}] = {\n${rows.join(",\n")}\n};\n`;
  };
  const caps = P === "BK" ? "" : k.capabilities.map((c, i) => `#define ${P}_CAP_${c.toUpperCase()} 0x${(1 << i).toString(16).padStart(2, "0")}\n`).join("") + k.rules.map((r, i) => `#define ${P}_RULE_${r.toUpperCase()} 0x${(1 << i).toString(16).padStart(2, "0")}\n`).join("") + `static const char *const ${P}_RULE_NAMES[${k.rules.length}] = { ${k.rules.map((r) => JSON.stringify(r)).join(", ")} };\n`;
  return `// generated by experiments/23-kernel-adapter. rules (adapter bits): ${k.rules.map((r, i) => `${i}=${r}`).join(", ")}\n// tracked firsts: ${k.firsts.join(", ")}\n#define ${P}_RULES ${k.rules.length}\n#define ${P}_ALL 0x${((1 << k.rules.length) - 1).toString(16)}\n${caps}${arr(`${P}_SEEN`, k.SEEN)}${arr(`${P}_N`, k.N)}${arr(`${P}_R`, k.R)}static inline int ${P.toLowerCase()}_step(uint8_t *st, uint8_t m, uint8_t adapter) {\n    uint8_t s = *st, e = ${P}_R[(${P}_SEEN[s] << 8) | m];\n    uint8_t b = e & adapter & 0x3f;\n    if (!b) *st = ${P}_N[s * 4 + (e >> 6)];\n    return b;\n}\n`;
}

if (import.meta.main) {
  const policy = (await Bun.file(new URL("../../demo/policy.json", import.meta.url)).json()) as GuardPolicy;
  const k = buildKernel(policy);
  const t0 = performance.now();
  const proof = proveAllAdapters(policy, k);
  const proofMs = performance.now() - t0;

  // cross-check vs createGuard for every non-empty rule subset
  let cross = 0, crossBad = 0, seed = 11;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) >>> 16) & 0xff;
  const denyEntries = Object.entries(policy.deny ?? {});
  const afterEntries = Object.entries(policy.denyAfter ?? {});
  for (let A = 1; A < 1 << k.rules.length; A++) {
    const sub: GuardPolicy = {
      deny: Object.fromEntries(denyEntries.filter((_, i) => A & (1 << i))),
      denyAfter: Object.fromEntries(afterEntries.filter((_, j) => A & (1 << (denyEntries.length + j)))),
    };
    const g = createGuard(sub);
    for (let run = 0; run < 300; run++) {
      let gs = g.initial(), s = 0;
      for (let step = 0; step < 16; step++) {
        const m = rnd() & rnd();
        const uses = k.capabilities.filter((c, i) => m & (1 << i) && g.capabilities.includes(c));
        const v = g.check(gs, uses);
        const r = kernelStep(k, A, s, m);
        cross++;
        if (v.allow !== (r.blocked === 0)) crossBad++;
        if (v.allow) gs = v.state;
        s = r.next;
      }
    }
  }

  // Bun speed: 1M sessions
  const Nn = 1_000_000, st = new Uint8Array(Nn), masks = new Uint8Array(64);
  for (let i = 0; i < 64; i++) masks[i] = rnd() & rnd();
  const { SEEN, R, N } = k;
  let blocked = 0;
  const b0 = performance.now();
  for (let step = 0; step < 8; step++) for (let i = 0; i < Nn; i++) {
    const s = st[i], e = R[(SEEN[s] << 8) | masks[(i + step) & 63]];
    const b = e & 0x1f & 0x3f;
    if (b) blocked++; else st[i] = N[s * 4 + (e >> 6)];
  }
  const ns = ((performance.now() - b0) * 1e6) / (8 * Nn);

  console.log(JSON.stringify({
    rules: k.rules, firsts: k.firsts,
    kernelBytes: { SEEN: k.SEEN.length, R: k.R.length, N: k.N.length, total: k.SEEN.length + k.R.length + k.N.length },
    adapterBytes: 1, stateBytesPerSession: 1,
    proof: { ...proof, ms: Math.round(proofMs) },
    crossCheckVsCreateGuard: { subsets: (1 << k.rules.length) - 1, calls: cross, mismatches: crossBad },
    bun: { sessions: Nn, nsPerStep: +ns.toFixed(2) },
  }, null, 2));
  await Bun.write(new URL("./bk_kernel.h", import.meta.url), emitC(k));
}
