import { createGuard, type GuardPolicy } from "../src/index.ts";

const $ = (id: string) => document.getElementById(id)!;
const esc = (s: string) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]!);

$("copy").addEventListener("click", async () => {
  await navigator.clipboard.writeText("bun add github:acoyfellow/bitproof");
  $("copy").textContent = "Copied";
  setTimeout(() => ($("copy").textContent = "Copy"), 1200);
});

// ---- live Worker ----
let session = "s-" + crypto.randomUUID().slice(0, 8);
let n = 0;
$("sid").textContent = `session ${session}`;

const hexState = (s: [number, number]) =>
  [s[0], s[1]].map((w) => (w >>> 0).toString(16).padStart(8, "0")).join("").replace(/(..)/g, "$1 ").trim();

async function call(uses: string[]) {
  const r = await fetch(`/api/check?session=${session}&uses=${uses.join(",")}`);
  const j = await r.json();
  if (n === 0) $("log").innerHTML = "";
  n++;
  const verdict = j.error ? `<span class="no">${esc(j.error)}</span>` : j.allow ? `<span class="ok">allow</span>` : `<span class="no">block · ${esc(j.rule)}</span>`;
  $("log").insertAdjacentHTML(
    "afterbegin",
    `<tr><td>${n}</td><td>${esc(uses.join(", "))}</td><td>${verdict}</td><td class="dim">${j.state ? hexState(j.state) : ""}</td><td class="dim">${j.colo ?? ""}</td></tr>`,
  );
}

$("reset").addEventListener("click", async () => {
  await fetch(`/api/reset?session=${session}`);
  session = "s-" + crypto.randomUUID().slice(0, 8);
  $("sid").textContent = `session ${session}`;
  n = 0;
  $("log").innerHTML = `<tr><td colspan="5" class="dim">No calls yet.</td></tr>`;
});

fetch("/api/policy")
  .then((r) => r.json())
  .then((j) => {
    $("caps").innerHTML = j.capabilities.map((c: string) => `<button class="btn ghost" data-c="${esc(c)}">${esc(c)}</button>`).join("");
    $("caps").querySelectorAll<HTMLButtonElement>("button").forEach((b) => b.addEventListener("click", () => call([b.dataset.c!])));
    ($("policy") as HTMLTextAreaElement).value = JSON.stringify(j.policy, null, 2);
    build();
  });

// ---- browser build ----
function build() {
  try {
    const policy = JSON.parse(($("policy") as HTMLTextAreaElement).value) as GuardPolicy;
    const t0 = performance.now();
    const g = createGuard(policy);
    const ms = performance.now() - t0;
    const p = g.proof;
    $("proof").innerHTML = `<span class="ok">ok</span> · ${p.rules}/${p.rules} deny rules UNSAT · ${p.wasmBytes} B wasm · ${p.opcodes} opcodes, ${p.violations} violations · ${p.wrongOf256}/256 wrong · ${ms.toFixed(2)} ms`;
    $("hex").textContent = Array.from(g.wasm, (b) => b.toString(16).padStart(2, "0")).join(" ");
  } catch (e) {
    $("proof").innerHTML = `<span class="no">${esc((e as Error).message)}</span>`;
    $("hex").textContent = "";
  }
}
$("build").addEventListener("click", build);
