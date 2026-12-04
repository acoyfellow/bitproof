#!/usr/bin/env bun
// bitproof build <policy.json> [out.wasm]
// Proves the policy, checks every opcode, writes guard.wasm for runtimes that forbid runtime compile (Workers).
import { createGuard, type GuardPolicy } from "./guard.ts";

const [cmd, input, out = "guard.wasm"] = process.argv.slice(2);
if (cmd !== "build" || !input) {
  console.error("usage: bitproof build <policy.json> [out.wasm]");
  process.exit(2);
}
const policy = (await Bun.file(input).json()) as GuardPolicy;
const g = createGuard(policy);
await Bun.write(out, g.wasm);
const p = g.proof;
console.log(
  `${out}: ${p.wasmBytes} B | ${p.rules}/${p.rules} deny rules UNSAT | ${p.opcodes} opcodes, ${p.violations} violations | ${p.wrongOf256}/256 wrong`,
);
console.log(`capabilities: ${g.capabilities.join(", ")}`);
