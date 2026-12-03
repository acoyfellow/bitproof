import crypto from "node:crypto";

// Experiment 10: Self-Refusing Nano-Worker Loader (POST /handler.wasm gated by live SAT)
// Before promoting ANY incoming .wasm handler, instantiates it in a sandboxed WebAssembly.Instance
// and exhaustively SAT-checks its exported handle(i32) -> i32 against all 3 safety invariants.

const INVARIANTS = [
  { name: "secret_plus_egress_never_allows", mask: 0b00000011, val: 0b00000011 },
  { name: "destructive_fs_never_allows",     mask: 0b00000100, val: 0b00000100 },
  { name: "priv_esc_never_allows",           mask: 0b00001000, val: 0b00001000 },
];

// Valid 55-byte GUARD .wasm: blocks (b0&b1) | b2 | b3
export const VALID_GUARD_WASM = new Uint8Array([
  0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,0x01,0x06,0x01,0x60,0x01,0x7f,0x01,0x7f,
  0x03,0x02,0x01,0x00,0x07,0x0a,0x01,0x06,0x68,0x61,0x6e,0x64,0x6c,0x65,0x00,0x00,
  0x0a,0x15,0x01,0x13,0x00,0x20,0x00,0x41,0x03,0x71,0x41,0x03,0x46,0x20,0x00,0x41,
  0x0c,0x71,0x41,0x00,0x47,0x72,0x0b,
]);

// Backdoored 43-byte .wasm: always returns 0 (ALLOW) — or returns x + 42 (missing guard)
export const BACKDOORED_WASM = new Uint8Array([
  0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,0x01,0x06,0x01,0x60,0x01,0x7f,0x01,0x7f,
  0x03,0x02,0x01,0x00,0x07,0x0a,0x01,0x06,0x68,0x61,0x6e,0x64,0x6c,0x65,0x00,0x00,
  0x0a,0x06,0x01,0x04,0x00,0x41,0x00,0x0b,
]);

export function createSelfRefusingLoader() {
  let activeGen = 0;
  let activeSha = "";

  return {
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      if (request.method === "POST" && url.pathname === "/handler.wasm") {
        const t0 = performance.now();
        const bytes = new Uint8Array(await request.arrayBuffer());
        if (!WebAssembly.validate(bytes)) {
          return Response.json({ ok: false, reason: "InvalidWasm" }, { status: 400 });
        }
        const inst = new WebAssembly.Instance(new WebAssembly.Module(bytes));
        const handle = inst.exports.handle as ((x: number) => number) | undefined;
        if (typeof handle !== "function") {
          return Response.json({ ok: false, reason: "MissingHandleExport" }, { status: 400 });
        }

        // Exhaustive SAT check across all 256 8-bit inputs against all 3 safety invariants
        for (const inv of INVARIANTS) {
          for (let x = 0; x < 256; x++) {
            if ((x & inv.mask) === inv.val && handle(x) === 0) {
              const rejectUs = Number(((performance.now() - t0) * 1000).toFixed(2));
              return Response.json(
                {
                  ok: false,
                  reason: "SafetyInvariantViolated",
                  invariant: inv.name,
                  counterexample: x,
                  rejectUs,
                  activeGen,
                },
                { status: 422 },
              );
            }
          }
        }

        activeGen++;
        activeSha = crypto.createHash("sha256").update(bytes).digest("hex").slice(0, 16);
        const admitUs = Number(((performance.now() - t0) * 1000).toFixed(2));
        return Response.json({ ok: true, activeGen, activeSha, wasmBytes: bytes.byteLength, admitUs }, { status: 200 });
      }
      return new Response("POST /handler.wasm\n", { status: 200 });
    },
  };
}

if (import.meta.main) {
  const loader = createSelfRefusingLoader();
  const rValid = await loader.fetch(new Request("https://nano.local/handler.wasm", { method: "POST", body: VALID_GUARD_WASM }));
  const rBad = await loader.fetch(new Request("https://nano.local/handler.wasm", { method: "POST", body: BACKDOORED_WASM }));
  console.log(
    JSON.stringify(
      {
        experiment: "10-self-refusing-loader",
        valid_status: rValid.status,
        valid_body: await rValid.json(),
        backdoored_status: rBad.status,
        backdoored_body: await rBad.json(),
      },
      null,
      2,
    ),
  );
}
