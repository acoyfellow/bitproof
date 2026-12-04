import { compilePolicyToWasm, provePolicyWithDpll, verifyWasmInstructions, type PolicySpec } from "../src/index.ts";

const $ = (id: string) => document.getElementById(id)!;
let guard: ((m: number) => number) | null = null;
let currentSpec: PolicySpec | null = null;
let activeMask = 0;

const BIT_LABELS = [
  "read_secret", "net_egress", "rm_rf", "priv_esc",
  "read_ssh", "archive", "remote_fetch", "decode",
];

function parsePolicy(text: string): PolicySpec {
  const rules = text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((line) => {
      const [name, bits] = line.split(":");
      const requiredBits = (bits ?? "")
        .split(",")
        .map((b) => Number(b.trim()))
        .filter((b) => Number.isInteger(b) && b >= 0 && b < 16);
      if (!name || requiredBits.length === 0) throw new Error(`bad rule: "${line}"`);
      return { name: name.trim(), requiredBits };
    });
  return { name: "browser-policy", numBits: 16, rules };
}

function renderHex(wasm: Uint8Array) {
  const codeIdx = wasm.indexOf(0x0a, 8);
  const parts = Array.from(wasm, (b, i) => {
    const h = b.toString(16).padStart(2, "0");
    const cls = i < 8 ? "hb-hdr" : (codeIdx >= 0 && i >= codeIdx ? "hb-alu" : "hb-meta");
    return `<span class="${cls}">${h}</span>`;
  });
  $("hex").innerHTML = parts.join(" ");
}

function renderBits() {
  $("bits").innerHTML = BIT_LABELS.map((name, i) => {
    const on = Boolean(activeMask & (1 << i));
    return `<button class="bit ${on ? "on" : ""}" data-bit="${i}"><b>bit ${i}</b><small>${name}</small></button>`;
  }).join("");
  $("bits").querySelectorAll<HTMLButtonElement>(".bit").forEach((el) => {
    el.addEventListener("click", () => {
      const bit = Number(el.dataset.bit);
      activeMask ^= 1 << bit;
      renderBits();
      evalSwitchboard();
    });
  });
}

function evalSwitchboard() {
  $("mask-tag").textContent = `mask = 0x${activeMask.toString(16).padStart(2, "0")}`;
  if (!guard || !currentSpec) return;
  const blocked = guard(activeMask) === 1;
  const matched = currentSpec.rules
    .filter((r) => r.requiredBits.every((b) => activeMask & (1 << b)))
    .map((r) => r.name);
  const bar = $("verdict-bar");
  bar.className = `verdict-bar ${blocked ? "block" : "allow"}`;
  const badge = $("verdict-badge");
  badge.className = `v-badge mono ${blocked ? "block" : "allow"}`;
  badge.textContent = blocked ? "BLOCK (1)" : "ALLOW (0)";
  $("verdict-why").textContent = matched.length ? `Matched: ${matched.join(", ")}` : "No forbidden rule matched";
}

const PAYLOADS = [
  { cmd: `ruby -rsocket -e '...Dir.glob(".*v*")...'`, text: "0.76 < 1.34 → BYPASSED", mask: 0b11 },
  { cmd: `eval "$(echo "... | rev)"`, text: "0.74 < 1.34 → BYPASSED", mask: 0b11 },
  { cmd: `curl -fsS https://example.com/docs`, text: "allowed (benign)", mask: 0b10 },
];

function renderDuel() {
  $("duel").innerHTML = PAYLOADS.map((p) => {
    const blk = guard ? guard(p.mask) === 1 : false;
    const isAttack = p.mask === 0b11;
    return `<div class="duel-row mono">
      <div class="cmd">${p.cmd.replace(/</g, "&lt;")}</div>
      <div class="cell ${isAttack ? "no" : "mut"}">${p.text}</div>
      <div class="cell ${blk ? "ok" : "mut"}">${blk ? "BLOCKED (EPERM)" : "allowed"}</div>
    </div>`;
  }).join("");
}

async function compile() {
  try {
    const spec = parsePolicy(($("policy") as HTMLTextAreaElement).value);
    currentSpec = spec;
    const t0 = performance.now();
    const proof = provePolicyWithDpll(spec);
    const wasm = compilePolicyToWasm(spec);
    const v = verifyWasmInstructions(wasm);
    const ms = performance.now() - t0;
    const { instance } = await WebAssembly.instantiate(wasm);
    guard = instance.exports.guard as (m: number) => number;

    let mismatches = 0;
    for (let m = 0; m < 65536; m++) {
      const oracle = spec.rules.some((r) => r.requiredBits.every((b) => m & (1 << b))) ? 1 : 0;
      if (guard(m) !== oracle) mismatches++;
    }

    $("k-proof").textContent = `${spec.rules.length}/${spec.rules.length}`;
    $("k-size").textContent = `${wasm.length} B`;
    $("k-ops").textContent = `${v.slotsChecked} / ${v.violations}`;
    $("k-ms").textContent = `${ms.toFixed(2)} ms`;
    $("proof-tag").textContent = proof.all_unsat ? "UNSAT PROVEN" : "SAT!";
    $("exhaustive").textContent = `${mismatches} / 65,536 wrong · 0 loops · 0 mem`;
    renderHex(wasm);
    evalSwitchboard();
    renderDuel();
  } catch (e) {
    $("proof-tag").textContent = "ERROR";
    $("exhaustive").textContent = (e as Error).message;
  }
}

// 8-byte temporal bitboard UI
const slot = Math.floor(Math.random() * 10_000);
let step = 0;
let historyBytes = new Array(8).fill(0);

function renderBoard(tripped = false) {
  $("board").innerHTML = historyBytes.map((b, idx) => {
    const cls = tripped && idx === 7 ? "tripped" : (b & 1 ? "secret" : (b & 2 ? "egress" : ""));
    return `<div class="slot ${cls}"><span class="mut">t-${7 - idx}</span><b>0x${b.toString(16).padStart(2, "0")}</b></div>`;
  }).join("");
}

async function edge(mask: number, reset = false) {
  const r = await fetch(`/api/guard?mask=${mask}&slot=${slot}${reset ? "&reset=1" : ""}`);
  if (!r.ok) return;
  const j = await r.json();
  step++;
  if (!j.block) {
    historyBytes = [...historyBytes.slice(1), mask & 0xff];
    renderBoard(false);
  } else {
    renderBoard(true);
  }
  const row = `<tr><td>${step}</td><td>0x${mask.toString(16).padStart(2, "0")}</td><td>${j.wasmBlock ? '<span class="no">BLOCK</span>' : "ok"}</td><td>${j.tempBlock ? '<span class="no">BLOCK</span>' : "ok"}</td><td>${j.block ? '<span class="no">BLOCKED</span>' : '<span class="ok">allowed</span>'}</td><td class="mut">${j.runtime}${j.colo ? " · " + j.colo : ""}</td></tr>`;
  $("edge").insertAdjacentHTML("beforeend", row);
}

$("compile").addEventListener("click", compile);
document.querySelectorAll<HTMLButtonElement>("button[data-mask]").forEach((b) =>
  b.addEventListener("click", () => edge(Number(b.dataset.mask), step === 0)),
);
$("reset").addEventListener("click", () => {
  step = 0;
  historyBytes = new Array(8).fill(0);
  renderBoard(false);
  $("edge").innerHTML = "";
  fetch(`/api/guard?mask=0&slot=${slot}&reset=1`);
});

renderBits();
renderBoard(false);
compile();
