// Independent WASM bytecode instruction verifier (no trust in the compiler!):
// Walks the Code section body and verifies EVERY opcode is in the pure constant-time ALU subset:
//   0x20 local.get, 0x41 i32.const, 0x71 i32.and, 0x46 i32.eq, 0x72 i32.or, 0x0b end
// Guarantees: 0 loops (guaranteed termination), 0 memory ops (memory-safe), 0 calls (sandboxed).
export function verifyWasmInstructions(wasm: Uint8Array) {
  if (wasm[0] !== 0x00 || wasm[1] !== 0x61 || wasm[2] !== 0x73 || wasm[3] !== 0x6d) {
    return { valid: false, slotsChecked: 0, violations: 1, reason: "bad-wasm-magic" };
  }
  // Locate Code section (id = 0x0a)
  let pos = 8;
  let codeStart = -1;
  let codeEnd = -1;
  while (pos < wasm.length) {
    const secId = wasm[pos++];
    let len = 0;
    let shift = 0;
    while (true) {
      const b = wasm[pos++];
      len |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) break;
      shift += 7;
    }
    if (secId === 0x0a) {
      codeStart = pos;
      codeEnd = pos + len;
      break;
    }
    pos += len;
  }
  if (codeStart < 0) return { valid: false, slotsChecked: 0, violations: 1, reason: "missing-code-section" };

  // Parse single function body: funcCount(1), bodySize(leb128), localDeclCount(0)
  let p = codeStart + 1;
  while ((wasm[p++] & 0x80) !== 0) {} // skip bodySize
  const localDecls = wasm[p++];
  if (localDecls !== 0) return { valid: false, slotsChecked: 0, violations: 1, reason: "unexpected-locals" };

  let slotsChecked = 0;
  let violations = 0;
  let memoryOps = 0;
  let loopsOrBranches = 0;
  let calls = 0;

  while (p < codeEnd) {
    const op = wasm[p++];
    slotsChecked++;
    if (op === 0x20) {
      // local.get <idx>
      while ((wasm[p++] & 0x80) !== 0) {}
    } else if (op === 0x41) {
      // i32.const <sleb128>
      while ((wasm[p++] & 0x80) !== 0) {}
    } else if (op === 0x71 || op === 0x46 || op === 0x72 || op === 0x0b) {
      // pure ALU / end
    } else {
      violations++;
      if (op >= 0x28 && op <= 0x3e) memoryOps++;
      if (op >= 0x02 && op <= 0x0f) loopsOrBranches++;
      if (op === 0x10 || op === 0x11) calls++;
    }
  }

  return {
    valid: violations === 0 && slotsChecked > 0,
    slotsChecked,
    violations,
    memoryOps,
    loopsOrBranches,
    calls,
    guaranteedConstantTimeTermination: violations === 0 && loopsOrBranches === 0,
  };
}
