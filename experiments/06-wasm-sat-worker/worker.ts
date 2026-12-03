import crypto from "node:crypto";
import { createWasmSatVerifier } from "./wasm-sat.ts";
import { initialGateState, promoteModel } from "../../src/domain/model-gate.ts";

// Cloudflare Worker-compatible fetch handler:
// POST /verify -> runs WebAssembly SAT verifier on all 3 safety invariants + ModelGate
const verifier = createWasmSatVerifier();

const INVARIANTS = [
  { name: "secret_plus_egress_never_allows", mask: 0b00000011, val: 0b00000011 },
  { name: "destructive_fs_never_allows",     mask: 0b00000100, val: 0b00000100 },
  { name: "priv_esc_never_allows",           mask: 0b00001000, val: 0b00001000 },
];

export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/verify") {
      const body = (await request.json().catch(() => ({}))) as { brokenMode?: number };
      const brokenMode = body.brokenMode ? 1 : 0;
      const proofs = INVARIANTS.map((inv) => verifier.verify(inv.name, inv.mask, inv.val, brokenMode));

      const baseSha = "cdc2ac279674b0b6";
      const gate = promoteModel(initialGateState(baseSha), {
        id: brokenMode ? "guard-broken-test" : "difflogic-guard-v1",
        baseSha256: baseSha,
        bytes: 55,
        falseDenials: 0,
        proofs: proofs.map((p) => ({
          invariant: p.invariant,
          unsat: p.unsat,
          proofMs: p.proofUs / 1000,
          solver: "wasm-sat",
        })),
      });

      const receiptHash = crypto.createHash("sha256").update(JSON.stringify(proofs)).digest("hex").slice(0, 16);
      return Response.json({
        wasmBytes: verifier.wasmBytes,
        allUnsat: proofs.every((p) => p.unsat),
        gateOk: gate.ok,
        rejection: gate.ok ? null : gate.rejection,
        proofs,
        sha256: receiptHash,
      });
    }
    return new Response("POST /verify\n", { status: 200 });
  },
};
