// Cloud PoP core: byte-for-byte port of pop/firmware/pop.inc classification + kernel step.
// Same policies, same tables, same 40-bit FNV-1a blocklist, same 1 B per client.
import { DK, HK } from "./kernels.gen.ts";

const u8 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
type K = { SEEN: Uint8Array; N: Uint8Array; R: Uint8Array; rules: string[]; caps: string[] };
export const DNS_K: K = { ...DK, SEEN: u8(DK.SEEN), N: u8(DK.N), R: u8(DK.R) };
export const HTTP_K: K = { ...HK, SEEN: u8(HK.SEEN), N: u8(HK.N), R: u8(HK.R) };
export const DK_ALL = (1 << DNS_K.rules.length) - 1;
export const HK_ALL = (1 << HTTP_K.rules.length) - 1;
export const RULE_RATE = 0x40;

/** Same as dk_step/hk_step in C: returns blocked bits, writes next state into st[i] only when allowed. */
export function step(k: K, st: Uint8Array, i: number, m: number, adapter: number): number {
  const s = st[i], e = k.R[(k.SEEN[s] << 8) | m];
  const b = e & adapter & 0x3f;
  if (!b) st[i] = k.N[s * 4 + (e >> 6)];
  return b;
}

const cap = (k: K, name: string) => 1 << k.caps.indexOf(name);
export const DCAP = { BLOCKLISTED: cap(DNS_K, "blocklisted"), INTERNAL: cap(DNS_K, "internal_name"), TUNNEL: cap(DNS_K, "tunnel_shape"), TXT: cap(DNS_K, "txt_query") };
export const HCAP = { METADATA: cap(HTTP_K, "cloud_metadata"), BLOCKLISTED: cap(HTTP_K, "blocklisted"), SECRET: cap(HTTP_K, "read_secret"), EGRESS: cap(HTTP_K, "net_egress") };

// ---- blocklist: "BL40" + u32 LE count + 8 pad + sorted 40-bit hashes (5 B BE) ----
export class Blocklist {
  n: number; body: Uint8Array; idx: Uint32Array;
  constructor(blob: ArrayBuffer | Uint8Array) {
    const b = blob instanceof Uint8Array ? blob : new Uint8Array(blob);
    if (String.fromCharCode(...b.subarray(0, 4)) !== "BL40") throw new Error("blocklist magic missing");
    this.n = b[4] | (b[5] << 8) | (b[6] << 16) | (b[7] << 24);
    this.body = b.subarray(16);
    this.idx = new Uint32Array(1025);
    let k = 0;
    for (let i = 0; i < this.n; i++) { const bk = ((this.body[i * 5] << 8) | this.body[i * 5 + 1]) >> 6; while (k <= bk) this.idx[k++] = i; }
    while (k <= 1024) this.idx[k++] = this.n;
  }
  private get(i: number) { const e = i * 5, b = this.body; return (b[e] * 2 ** 32) + ((b[e + 1] << 24) >>> 0) + (b[e + 2] << 16) + (b[e + 3] << 8) + b[e + 4]; }
  has(s: string) {
    const h = fnv40(s), bk = Math.floor(h / 2 ** 30);
    let lo = this.idx[bk], hi = this.idx[bk + 1];
    while (lo < hi) { const mid = (lo + hi) >>> 1, v = this.get(mid); if (v === h) return true; if (v < h) lo = mid + 1; else hi = mid; }
    return false;
  }
  match(name: string) {
    let i = 0;
    for (let level = 0; level < 10 && i < name.length; level++) {
      const d = name.indexOf(".", i);
      if (d < 0) break;
      if (this.has(name.slice(i))) return true;
      i = d + 1;
    }
    return false;
  }
}

/** 64-bit FNV-1a, low 40 bits, as a JS number (exact: < 2^53). Bytes = latin-1 of s (names are ASCII). */
export function fnv40(s: string): number {
  let lo = 0x84222325, hi = 0xcbf29ce4;
  for (let i = 0; i < s.length; i++) {
    lo ^= s.charCodeAt(i) & 0xff;
    // (hi:lo) * 0x100000001b3 = (hi:lo) * 0x1b3 + ((lo * 0x100) << 32)
    const l0 = (lo & 0xffff) * 0x1b3, l1 = (lo >>> 16) * 0x1b3;
    const nlo = l0 + (l1 & 0xffff) * 65536;
    const carry = Math.floor(nlo / 2 ** 32) + Math.floor(l1 / 0x10000);
    const nhi = (Math.imul(hi, 0x1b3) + carry + Math.imul(lo, 0x100)) >>> 0;
    lo = nlo >>> 0; hi = nhi;
  }
  return (hi & 0xff) * 2 ** 32 + lo;
}

const hostIs = (h: string, suf: string) => h === suf || (h.length > suf.length && h.endsWith("." + suf));
const firstLabelIs = (h: string, lab: string) => h.length > lab.length && h.startsWith(lab + ".");
const INTERNAL_SUFFIX = ["internal", "corp", "local", "lan", "home.arpa", "intranet"];
const SECRET_LABEL = ["vault", "secrets", "kms", "secretsmanager"];
const METADATA_HOST = ["169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254"];
const EGRESS_HOST = ["pastebin.com", "paste.ee", "transfer.sh", "webhook.site", "requestbin.com", "pipedream.net", "ngrok.io", "ngrok-free.app", "ngrok.app",
  "file.io", "0x0.st", "termbin.com", "hooks.slack.com", "discord.com", "interact.sh", "oast.fun", "burpcollaborator.net"];
const SECRET_PATH = ["/.env", "/.ssh/", "/secrets", "/.aws/credentials", "/.git-credentials", "/.netrc"];

export interface DnsQ { name: string; qtype: number; qend: number; ecs: number | null }
/** Same as dns_parse in C (+ EDNS client-subnet, as the bridge reads it). */
export function dnsParse(p: Uint8Array): DnsQ | null {
  if (p.length < 17) return null;
  let i = 12; const labels: string[] = [];
  let total = 0;
  while (i < p.length) {
    const l = p[i++];
    if (l === 0) break;
    if (l & 0xc0 || i + l > p.length || total + l + 1 > 253) return null;
    labels.push(String.fromCharCode(...p.subarray(i, i + l)).toLowerCase());
    total += l + 1; i += l;
  }
  if (i + 4 > p.length || !labels.length) return null;
  const qtype = (p[i] << 8) | p[i + 1], qend = i + 4;
  let ecs: number | null = null;
  // additional section: find OPT (type 41) with option 8 (client subnet)
  const an = (p[6] << 8) | p[7], ns = (p[8] << 8) | p[9], ar = (p[10] << 8) | p[11];
  if (an === 0 && ns === 0 && ar > 0) {
    let j = qend;
    for (let r = 0; r < ar && j + 11 <= p.length; r++) {
      if (p[j] !== 0) break;
      const type = (p[j + 1] << 8) | p[j + 2], rdlen = (p[j + 9] << 8) | p[j + 10];
      const rd = p.subarray(j + 11, j + 11 + rdlen);
      if (type === 41) {
        for (let k = 0; k + 4 <= rd.length;) {
          const code = (rd[k] << 8) | rd[k + 1], olen = (rd[k + 2] << 8) | rd[k + 3];
          if (code === 8) { let v = 0; for (const b of rd.subarray(k + 8, k + 4 + olen)) v = v * 256 + b; ecs = v; }
          k += 4 + olen;
        }
      }
      j += 11 + rdlen;
    }
  }
  return { name: labels.join("."), qtype, qend, ecs };
}

export function dnsCaps(bl: Blocklist, name: string, qtype: number): number {
  let m = 0;
  if (bl.match(name)) m |= DCAP.BLOCKLISTED;
  if (INTERNAL_SUFFIX.some((s) => hostIs(name, s)) || SECRET_LABEL.some((l) => firstLabelIs(name, l))) m |= DCAP.INTERNAL;
  let tun = name.length >= 90;
  for (const lab of name.split(".")) {
    const dig = [...lab].filter((c) => c >= "0" && c <= "9").length;
    if (lab.length >= 28 || (lab.length >= 16 && dig * 10 >= lab.length * 3)) tun = true;
  }
  if (tun) m |= DCAP.TUNNEL;
  if (qtype === 16 || qtype === 10) m |= DCAP.TXT;
  return m;
}

export function httpCaps(bl: Blocklist, method: string, host: string, path: string): number {
  let m = 0;
  host = host.toLowerCase();
  if (METADATA_HOST.includes(host)) m |= HCAP.METADATA;
  if (bl.match(host)) m |= HCAP.BLOCKLISTED;
  if (SECRET_LABEL.some((l) => firstLabelIs(host, l)) || host.includes("secretsmanager.") || hostIs(host, "vault.azure.net")) m |= HCAP.SECRET;
  if (SECRET_PATH.some((s) => path.includes(s))) m |= HCAP.SECRET;
  if (method === "POST" || method === "PUT" || method === "PATCH") m |= HCAP.EGRESS;
  if (EGRESS_HOST.some((s) => hostIs(host, s))) m |= HCAP.EGRESS;
  return m;
}

export const DNS_CLIENTS = 25000, HTTP_BASE = 25000, STATE_N = 50000;
/** Client ids exactly as the bridge + stick compute them. */
export const dnsClient = (ecs: number) => (ecs % 50000) % DNS_CLIENTS;
export const httpAgent = (user: string) => {
  const n = user.startsWith("agent") && /^\d+$/.test(user.slice(5)) ? Number(user.slice(5)) : crc32(user);
  return (n % 50000) % 25000;
};
export function crc32(s: string) {
  let c = ~0;
  for (let i = 0; i < s.length; i++) { c ^= s.charCodeAt(i) & 0xff; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1)); }
  return ~c >>> 0;
}

/** 1 B rate byte, same as rate_hit in C: hi nibble = second mod 16, lo nibble = count, 0xF = banned for 8 s. */
export function rateHit(rate: Uint8Array, i: number, limit: number, nowSec: number): "ok" | "banned" | "new-ban" {
  const now = nowSec & 0xf, r = rate[i], e = r >> 4, c = r & 0xf;
  if (c === 0xf) { if (((now - e) & 0xf) < 8) return "banned"; rate[i] = (now << 4) | 1; return "ok"; }
  if (r === 0 || e !== now) { rate[i] = (now << 4) | 1; return "ok"; }
  if (c + 1 > limit) { rate[i] = (now << 4) | 0xf; return "new-ban"; }
  rate[i] = (now << 4) | (c + 1);
  return "ok";
}
