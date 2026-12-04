// Build + prove the two pocket-gateway kernels (DNS, HTTP) and emit firmware headers.
import { buildKernel, proveAllAdapters, emitC } from "../23-kernel-adapter/run.ts";
for (const [name, P] of [["dns", "DK"], ["http", "HK"]] as const) {
  const policy = await Bun.file(new URL(`./${name}-policy.json`, import.meta.url)).json();
  const k = buildKernel(policy);
  const proof = proveAllAdapters(policy, k);
  await Bun.write(new URL(`./${P.toLowerCase()}_kernel.h`, import.meta.url), emitC(k, P));
  console.log(JSON.stringify({ kernel: name, caps: k.capabilities, rules: k.rules, firsts: k.firsts, bytes: k.SEEN.length + k.R.length + k.N.length, proof }));
}
