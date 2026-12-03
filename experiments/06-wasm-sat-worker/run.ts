import worker from "./worker.ts";

// Run 1,000x warmup + benchmark on the Worker fetch() handler for both valid and broken guards
const validRes = await (await worker.fetch(new Request("https://bitproof.local/verify", {
  method: "POST",
  body: JSON.stringify({ brokenMode: 0 }),
}))).json();

const brokenRes = await (await worker.fetch(new Request("https://bitproof.local/verify", {
  method: "POST",
  body: JSON.stringify({ brokenMode: 1 }),
}))).json();

const N = 1000;
const t0 = performance.now();
for (let i = 0; i < N; i++) {
  await worker.fetch(new Request("https://bitproof.local/verify", {
    method: "POST",
    body: JSON.stringify({ brokenMode: 0 }),
  }));
}
const avgWorkerVerifyUs = Number((((performance.now() - t0) * 1000) / N).toFixed(2));

console.log(JSON.stringify({
  experiment: "06-wasm-sat-worker",
  wasm_bytes: validRes.wasmBytes,
  avg_worker_verify_us: avgWorkerVerifyUs,
  valid_guard: validRes,
  broken_guard_caught: {
    gateOk: brokenRes.gateOk,
    rejection: brokenRes.rejection,
    counterexample: brokenRes.proofs.find((p: { unsat: boolean }) => !p.unsat),
  },
}, null, 2));
