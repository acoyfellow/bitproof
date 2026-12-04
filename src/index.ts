// bitproof public API: declarative policy -> DPLL UNSAT proof -> verified .wasm guard.
export { compilePolicyToWasm, provePolicyWithDpll } from "./compiler.ts";
export type { PolicySpec, ForbiddenRule } from "./compiler.ts";
export { verifyWasmInstructions } from "./verify.ts";
export { solveDpll } from "./dpll.ts";
export type { Clause, SatResult } from "./dpll.ts";
export { createGuard } from "./guard.ts";
export type { Guard, GuardPolicy, GuardState, GuardOptions, GuardProof, Verdict } from "./guard.ts";
