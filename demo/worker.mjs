// Edge half of the demo: the same 83 B policy guard, statically embedded (workerd forbids runtime
// wasm codegen), plus 8-byte temporal state per session slot.
import guardModule from "./guard.wasm";

const guard = new WebAssembly.Instance(guardModule).exports.guard;
const SLOTS = 10_000;
const hi = new Int32Array(SLOTS);
const lo = new Int32Array(SLOTS);

function temporalBlock(h, l) {
  let seen = 0;
  for (const w of [h, l]) {
    for (let sh = 24; sh >= 0; sh -= 8) {
      const x = (w >>> sh) & 0xff;
      if (x & 0x0c) return 1;
      if (x & 0x01) seen = 1;
      if (seen && x & 0x02) return 1;
    }
  }
  return 0;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/guard") {
      const mask = Number(url.searchParams.get("mask") ?? 0) & 0xffff;
      const slot = Math.abs(Number(url.searchParams.get("slot") ?? 0)) % SLOTS;
      if (url.searchParams.has("reset")) { hi[slot] = 0; lo[slot] = 0; }
      const t0 = performance.now();
      const nh = (hi[slot] << 8) | (lo[slot] >>> 24);
      const nl = (lo[slot] << 8) | (mask & 0xff);
      const wasmBlock = guard(mask);
      const tempBlock = temporalBlock(nh, nl);
      const block = wasmBlock | tempBlock;
      if (!block) { hi[slot] = nh; lo[slot] = nl; }
      return Response.json({ runtime: "workerd", colo: request.cf?.colo ?? null, mask, slot, wasmBlock, tempBlock, block, decisionMs: performance.now() - t0 });
    }
    return env.ASSETS.fetch(request);
  },
};
