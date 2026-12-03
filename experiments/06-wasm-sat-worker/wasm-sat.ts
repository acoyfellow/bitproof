// Zero-dependency WebAssembly binary builder for a real Boolean-circuit SAT verifier.
// Compiles an exhaustive 2^8 SAT checker into a valid .wasm module that runs identically
// in Cloudflare Workers (workerd / V8), Bun, Node, and ESP32 wasm3.
//
// Exported WASM function:
//   check_unsat(fixedMask: i32, fixedVal: i32, brokenMode: i32) -> i32
//     Returns 0 if UNSAT (no input matching fixedMask/fixedVal can ever output ALLOW=0).
//     Returns (counterexample + 1) if SAT (exact 8-bit input that violates the invariant).

function uleb(n: number): number[] {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

export function buildSatVerifierWasm(): Uint8Array {
  // Type section: 1 func type: (i32, i32, i32) -> (i32)
  const typeSec = section(1, [1, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
  // Function section: 1 func of type 0
  const funcSec = section(3, [1, 0]);
  // Export section: export "check_unsat" -> func 0
  const name = Array.from(new TextEncoder().encode("check_unsat"));
  const exportSec = section(7, [1, name.length, ...name, 0x00, 0]);

  // Locals:
  //   param 0: fixedMask
  //   param 1: fixedVal
  //   param 2: brokenMode (0 = real 6-gate guard, 1 = broken guard missing priv_esc gate)
  //   local 3: x (loop counter 0..255)
  //   local 4: out (circuit output: 1=BLOCK, 0=ALLOW)
  const body: number[] = [
    1, 2, 0x7f, // 2 extra i32 locals (local 3 = x, local 4 = out)
    0x41, 0x00, 0x21, 0x03, // x = 0

    0x02, 0x40, // block $done
      0x03, 0x40, // loop $L
        // if (x >= 256) break $done
        0x20, 0x03, 0x41, ...uleb(256), 0x4e, // i32.ge_s
        0x0d, 0x01, // br_if $done

        // if ((x & fixedMask) == fixedVal) {
        0x20, 0x03, 0x20, 0x00, 0x71, // x & fixedMask
        0x20, 0x01, 0x46,             // == fixedVal
        0x04, 0x40, // if
          // Compute 6-gate Boolean circuit on 8-bit x:
          // g0 = ((x & 3) == 3)               [b0 & b1: secret + egress]
          // g1 = ((x & 4) != 0)               [b2: destructive_fs]
          // g1b = (brokenMode == 0) & ((x & 8) != 0) [b3: priv_esc, dropped in brokenMode]
          // out = g0 | g1 | g1b
          0x20, 0x03, 0x41, 0x03, 0x71, 0x41, 0x03, 0x46, // g0
          0x20, 0x03, 0x41, 0x04, 0x71, 0x41, 0x00, 0x47, // g1
          0x72, // g0 | g1
          0x20, 0x02, 0x45, // brokenMode == 0 (i32.eqz)
          0x20, 0x03, 0x41, 0x08, 0x71, 0x41, 0x00, 0x47, // (x & 8) != 0
          0x71, // (brokenMode == 0) & b3
          0x72, // out = g0 | g1 | g1b
          0x21, 0x04, // local.set $out

          // if (out == 0) return x + 1 (SAT counterexample!)
          0x20, 0x04, 0x45,
          0x04, 0x40,
            0x20, 0x03, 0x41, 0x01, 0x6a, // x + 1
            0x0f, // return
          0x0b,
        0x0b,

        // x = x + 1; continue $L
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
        0x0c, 0x00, // br $L
      0x0b,
    0x0b,

    // No counterexample found -> UNSAT (return 0)
    0x41, 0x00,
    0x0b, // end func
  ];

  const codeSec = section(10, [1, ...uleb(body.length), ...body]);

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, // \0asm
    0x01, 0x00, 0x00, 0x00, // version 1
    ...typeSec,
    ...funcSec,
    ...exportSec,
    ...codeSec,
  ]);
}

export interface WasmSatProof {
  invariant: string;
  unsat: boolean;
  counterexample: number | null;
  proofUs: number;
}

export function createWasmSatVerifier() {
  const bytes = buildSatVerifierWasm();
  if (!WebAssembly.validate(bytes)) {
    throw new Error("Generated SAT verifier WASM failed WebAssembly.validate()");
  }
  const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes));
  const checkUnsat = instance.exports.check_unsat as (
    fixedMask: number,
    fixedVal: number,
    brokenMode: number,
  ) => number;

  return {
    wasmBytes: bytes.byteLength,
    verify(invariant: string, fixedMask: number, fixedVal: number, brokenMode = 0): WasmSatProof {
      const t0 = performance.now();
      const raw = checkUnsat(fixedMask, fixedVal, brokenMode);
      const proofUs = Number(((performance.now() - t0) * 1000).toFixed(3));
      return {
        invariant,
        unsat: raw === 0,
        counterexample: raw === 0 ? null : raw - 1,
        proofUs,
      };
    },
  };
}
