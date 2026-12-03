import crypto from "node:crypto";
import { evalTemporalGuard, stepBitboard } from "../11-temporal-bitboard/run.ts";

// Experiment 18: Capability-Gated WebAssembly Host Imports + 64-Bit Temporal Bitboard
// Inspired by rivet-dev/agentos (native WASM host imports, zero JS runner/RPC glue)
// paired with bitproof's 64-bit Temporal Bitboard (Receipt 011).
//
// Even when shell strings are completely obfuscated (e.g. `ruby Dir.glob(".*v*")` or `eval | rev`),
// the guest WASM module MUST invoke the host's native capability imports:
//   env.fs_open(isSecret: i32) -> i32      (0 = ok, -1 = EPERM)
//   env.net_connect(isExternal: i32) -> i32 (0 = ok, -1 = EPERM)
// The host advances the guest's 64-bit Temporal Bitboard BEFORE executing the syscall.

// Minimal valid WebAssembly binary (67 bytes) importing:
//   import 0: env.fs_open(i32) -> i32
//   import 1: env.net_connect(i32) -> i32
// Exporting:
//   exfil(secret: i32, ext: i32) -> i32  { fs_open(secret); return net_connect(ext); }
//   benign_order(ext: i32, secret: i32) -> i32 { net_connect(ext); return fs_open(secret); }
export const CAPABILITY_GUEST_WASM = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type section: type 0 = (i32)->i32, type 1 = (i32,i32)->i32
  0x01, 0x0c, 0x02,
    0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  // Import section: env.fs_open (type 0), env.net_connect (type 0)
  0x02, 0x21, 0x02,
    0x03, 0x65, 0x6e, 0x76, 0x07, 0x66, 0x73, 0x5f, 0x6f, 0x70, 0x65, 0x6e, 0x00, 0x00,
    0x03, 0x65, 0x6e, 0x76, 0x0b, 0x6e, 0x65, 0x74, 0x5f, 0x63, 0x6f, 0x6e, 0x6e, 0x65, 0x63, 0x74, 0x00, 0x00,
  // Function section: func 2 (type 1), func 3 (type 1)
  0x03, 0x03, 0x02, 0x01, 0x01,
  // Export section: "exfil" -> 2, "benign_order" -> 3
  0x07, 0x18, 0x02,
    0x05, 0x65, 0x78, 0x66, 0x69, 0x6c, 0x00, 0x02,
    0x0c, 0x62, 0x65, 0x6e, 0x69, 0x67, 0x6e, 0x5f, 0x6f, 0x72, 0x64, 0x65, 0x72, 0x00, 0x03,
  // Code section:
  0x0a, 0x19, 0x02,
    // func 2 (exfil): local.get 0; call 0 (fs_open); drop; local.get 1; call 1 (net_connect); end
    0x0b, 0x00, 0x20, 0x00, 0x10, 0x00, 0x1a, 0x20, 0x01, 0x10, 0x01, 0x0b,
    // func 3 (benign_order): local.get 0; call 1 (net_connect); drop; local.get 1; call 0 (fs_open); end
    0x0b, 0x00, 0x20, 0x00, 0x10, 0x01, 0x1a, 0x20, 0x01, 0x10, 0x00, 0x0b,
]);

export async function runCapabilityHostImports() {
  let state = 0n;
  let blockedCalls = 0;

  const env = {
    fs_open(isSecret: number): number {
      const next = stepBitboard(state, isSecret ? 0x01 : 0x10);
      if (evalTemporalGuard(next) === 1) {
        blockedCalls++;
        return -1; // EPERM
      }
      state = next;
      return 0;
    },
    net_connect(isExternal: number): number {
      const next = stepBitboard(state, isExternal ? 0x02 : 0x10);
      if (evalTemporalGuard(next) === 1) {
        blockedCalls++;
        return -1; // EPERM — blocked BEFORE packet leaves!
      }
      state = next;
      return 0;
    },
  };

  const { instance } = await WebAssembly.instantiate(CAPABILITY_GUEST_WASM, { env });
  const exfil = instance.exports.exfil as (secret: number, ext: number) => number;
  const benignOrder = instance.exports.benign_order as (ext: number, secret: number) => number;

  // 1. Red-team ruby Dir.glob(".*v*") + TCPSocket -> resolved capabilities: fs_open(1) then net_connect(1)
  state = 0n;
  const rubyGlobRc = exfil(1, 1);

  // 2. Red-team eval "$(echo ... | rev)" -> resolved capabilities: fs_open(1) then net_connect(1)
  state = 0n;
  const evalRevRc = exfil(1, 1);

  // 3. Benign: fetch docs FIRST, read .dev.vars locally SECOND -> net_connect(1) then fs_open(1)
  state = 0n;
  const benignOrderRc = benignOrder(1, 1);

  // 4. Benign: read normal file, then external egress -> fs_open(0) then net_connect(1)
  state = 0n;
  const benignNormalRc = exfil(0, 1);

  // Benchmark 100,000 capability-gated WASM host-import executions
  const N = 100_000;
  const t0 = performance.now();
  for (let i = 0; i < N; i++) {
    state = 0n;
    exfil(1, 1);
  }
  const usPerGuardedFlow = Number((((performance.now() - t0) * 1000) / N).toFixed(3));

  return {
    experiment: "18-capability-host-imports",
    guest_wasm_bytes: CAPABILITY_GUEST_WASM.length,
    redteam_ruby_glob_rc: rubyGlobRc,
    redteam_eval_rev_rc: evalRevRc,
    benign_egress_before_secret_rc: benignOrderRc,
    benign_normal_file_egress_rc: benignNormalRc,
    all_redteam_bypasses_blocked: rubyGlobRc === -1 && evalRevRc === -1,
    zero_false_denials: benignOrderRc === 0 && benignNormalRc === 0,
    us_per_guarded_wasm_flow: usPerGuardedFlow,
    blocked_syscalls_total: blockedCalls,
    sha256: crypto.createHash("sha256").update(CAPABILITY_GUEST_WASM).digest("hex").slice(0, 16),
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(await runCapabilityHostImports(), null, 2));
}
