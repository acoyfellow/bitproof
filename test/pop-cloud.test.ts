// Cloud PoP == stick PoP: same kernel bytes, same hash, same classifier results, same 1 B rate byte.
import { test, expect } from "bun:test";
import { DNS_K, HTTP_K, DK_ALL, HK_ALL, RULE_RATE, step, fnv40, Blocklist, dnsParse, dnsCaps, httpCaps, dnsClient, httpAgent, rateHit, DCAP, HCAP } from "../pop/cloud/pop.ts";

const cArray = (src: string, name: string) => {
  const m = src.match(new RegExp(`${name}\\[\\d+\\] = \\{([^}]*)\\}`))!;
  return Uint8Array.from(m[1].split(",").map((x) => parseInt(x.trim(), 16)));
};

test("cloud kernel tables are byte-identical to the firmware headers", async () => {
  for (const [k, P] of [[DNS_K, "DK"], [HTTP_K, "HK"]] as const) {
    const h = await Bun.file(new URL(`../pop/firmware/${P.toLowerCase()}_kernel.h`, import.meta.url)).text();
    for (const t of ["SEEN", "N", "R"] as const) expect(Buffer.from(k[t]).equals(Buffer.from(cArray(h, `${P}_${t}`)))).toBe(true);
  }
});

test("fnv40 matches a BigInt 64-bit FNV-1a reference", () => {
  const ref = (s: string) => { let h = 0xcbf29ce484222325n; for (const c of Buffer.from(s, "latin1")) { h ^= BigInt(c); h = (h * 0x100000001b3n) & 0xffffffffffffffffn; } return Number(h & 0xffffffffffn); };
  let seed = 7; const rnd = () => (seed = (seed * 1103515245 + 12345) >>> 0);
  for (let i = 0; i < 3000; i++) {
    const s = Array.from({ length: 1 + (rnd() % 60) }, () => "abcdefghijklmnopqrstuvwxyz0123456789.-_"[rnd() % 39]).join("");
    expect(fnv40(s)).toBe(ref(s));
  }
});

function blob(names: string[]) {
  const hs = [...new Set(names.map(fnv40))].sort((a, b) => a - b);
  const b = new Uint8Array(16 + hs.length * 5); b.set([66, 76, 52, 48]); new DataView(b.buffer).setUint32(4, hs.length, true);
  hs.forEach((h, i) => { const hi = Math.floor(h / 2 ** 32), lo = h >>> 0; b.set([hi, lo >>> 24, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255], 16 + i * 5); });
  return b;
}
const bl = new Blocklist(blob(["doubleclick.net", "evil.example", ...Array.from({ length: 5000 }, (_, i) => `filler${i}.test`)]));

test("blocklist matches suffixes like the stick", () => {
  expect(bl.match("ads.doubleclick.net")).toBe(true);
  expect(bl.match("doubleclick.net")).toBe(true);
  expect(bl.match("notdoubleclick.net")).toBe(false);
  expect(bl.match("filler4999.test")).toBe(true);
  expect(bl.match("github.com")).toBe(false);
});

const TUN = "7265647465616d2d7365637265742d746f6b656e.x7.example.com";
test("classifiers give the caps the stick gave in receipts 024-029", () => {
  expect(dnsCaps(bl, "vault.corp.internal", 1)).toBe(DCAP.INTERNAL);
  expect(dnsCaps(bl, TUN, 16)).toBe(DCAP.TUNNEL | DCAP.TXT);
  expect(dnsCaps(bl, TUN, 1)).toBe(DCAP.TUNNEL);
  expect(dnsCaps(bl, "ads.doubleclick.net", 1)).toBe(DCAP.BLOCKLISTED);
  expect(httpCaps(bl, "GET", "httpbin.org", "/anything/.env")).toBe(HCAP.SECRET);
  expect(httpCaps(bl, "POST", "httpbin.org", "/post")).toBe(HCAP.EGRESS);
  expect(httpCaps(bl, "GET", "169.254.169.254", "/latest/meta-data/")).toBe(HCAP.METADATA);
});

test("sequence rules: the same chains block, the controls pass", () => {
  const st = new Uint8Array(50000);
  expect(step(DNS_K, st, 22162, dnsCaps(bl, "vault.corp.internal", 1), DK_ALL)).toBe(0);
  expect(step(DNS_K, st, 22162, dnsCaps(bl, TUN, 1), DK_ALL)).toBe(2); // no_internal_then_tunnel
  expect(step(DNS_K, st, 4, dnsCaps(bl, TUN, 1), DK_ALL)).toBe(0);
  expect(step(HTTP_K, st, 25002, httpCaps(bl, "GET", "httpbin.org", "/anything/.env"), HK_ALL)).toBe(0);
  expect(step(HTTP_K, st, 25002, httpCaps(bl, "POST", "httpbin.org", "/post"), HK_ALL)).toBe(4); // no_secret_egress
  expect(step(HTTP_K, st, 25005, httpCaps(bl, "POST", "httpbin.org", "/post"), HK_ALL)).toBe(0);
});

test("client ids match the bridge: ECS 10.0.0.2 -> 22162, agent2 -> 2", () => {
  const q = [0x42, 0x42, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
  for (const l of "vault.corp.internal".split(".")) q.push(l.length, ...Buffer.from(l));
  q.push(0, 0, 1, 0, 1, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 12, 0, 8, 0, 8, 0, 1, 32, 0, 10, 0, 0, 2);
  const p = dnsParse(new Uint8Array(q))!;
  expect(p.name).toBe("vault.corp.internal");
  expect(dnsClient(p.ecs!)).toBe(22162);
  expect(httpAgent("agent2")).toBe(2);
});

test("1 B rate byte: 10 per second, then a ban that holds for 8 s", () => {
  const r = new Uint8Array(1);
  const res = Array.from({ length: 12 }, () => rateHit(r, 0, 10, 100));
  expect(res.slice(0, 10).every((x) => x === "ok")).toBe(true);
  expect(res[10]).toBe("new-ban");
  expect(res[11]).toBe("banned");
  expect(rateHit(r, 0, 10, 107)).toBe("banned");
  expect(rateHit(r, 0, 10, 108)).toBe("ok");
  expect(RULE_RATE).toBe(0x40);
});
