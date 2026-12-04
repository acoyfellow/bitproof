// Cloud PoP: the same PoP as the $15 sticks, as one Cloudflare Worker + one Durable Object.
//   /dns-query   DoH resolver (RFC 8484). Blocklist + sequence kernel + rate limit, then 1.1.1.1.
//   /fetch       agent egress proxy: ?url=, method from the request, agent from Basic auth user or x-agent.
//   /sync        edge sync for stick bridges: push local changes, pull everyone else's.
//   /state       JSON: counters, edges, last events.   /   live page.
// State: 25,000 DNS clients + 25,000 agents x 1 B kernel state + 1 B rate byte. One object holds all of it.
import { DurableObject } from "cloudflare:workers";
import blob from "./blocklist.bin";
import page from "./index.html";
import { Blocklist, DNS_K, HTTP_K, DK_ALL, HK_ALL, RULE_RATE, step, dnsParse, dnsCaps, httpCaps, dnsClient, httpAgent, crc32, rateHit, HTTP_BASE, STATE_N } from "./pop.ts";

const bl = new Blocklist(blob as ArrayBuffer);
const LIMIT = 10;
const UPSTREAM = "https://cloudflare-dns.com/dns-query";

type Ev = { seq: number; t: number; origin: string; type: "s" | "b"; kind: 0 | 1; client: number; val: number };
type Log = { t: number; edge: string; kind: string; client: number; name: string; rules: string[]; us: number };

interface Env { EDGE: DurableObjectNamespace<Edge> }

export class Edge extends DurableObject<Env> {
  st = new Uint8Array(STATE_N);
  rate = new Uint8Array(STATE_N);
  seq = 0;
  events: Ev[] = [];
  log: Log[] = [];
  edges: Record<string, { lastSeen: number; pushed: number; pulled: number }> = {};
  n = { dns: 0, dnsBlocked: 0, http: 0, httpBlocked: 0, bans: 0 };
  ready: Promise<void>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ready = ctx.blockConcurrencyWhile(async () => {
      const s = await ctx.storage.get<Uint8Array>("st");
      if (s) this.st.set(new Uint8Array(s));
      this.seq = (await ctx.storage.get<number>("seq")) ?? 0;
    });
  }

  private emit(origin: string, type: "s" | "b", kind: 0 | 1, client: number, val: number) {
    const e: Ev = { seq: ++this.seq, t: Date.now(), origin, type, kind, client, val };
    this.events.push(e);
    if (this.events.length > 2000) this.events.splice(0, this.events.length - 2000);
    if (type === "s") this.ctx.storage.put({ st: this.st, seq: this.seq });
  }
  private note(l: Log) { this.log.unshift(l); if (this.log.length > 40) this.log.pop(); }

  async dns(client: number, name: string, qtype: number, edge = "cloud") {
    const t0 = performance.now();
    let rules = 0, caps = 0;
    const r = rateHit(this.rate, client, LIMIT, Math.floor(Date.now() / 1000));
    if (r !== "ok") { rules = RULE_RATE; if (r === "new-ban") { this.n.bans++; this.emit(edge, "b", 0, client, 0); } }
    else {
      const before = this.st[client];
      rules = step(DNS_K, this.st, client, (caps = dnsCaps(bl, name, qtype)), DK_ALL);
      if (this.st[client] !== before) this.emit(edge, "s", 0, client, this.st[client]);
    }
    const us = Math.round((performance.now() - t0) * 1000);
    this.n.dns++; if (rules) this.n.dnsBlocked++;
    const why = names(rules, DNS_K.rules);
    this.note({ t: Date.now(), edge, kind: "dns", client, name, rules: why, us });
    return { rules, caps, why, state: this.st[client] };
  }

  async http(agent: number, method: string, host: string, path: string, edge = "cloud") {
    const t0 = performance.now();
    let rules = 0, caps = 0;
    const r = rateHit(this.rate, HTTP_BASE + agent, LIMIT, Math.floor(Date.now() / 1000));
    if (r !== "ok") { rules = RULE_RATE; if (r === "new-ban") { this.n.bans++; this.emit(edge, "b", 1, agent, 0); } }
    else {
      const i = HTTP_BASE + agent, before = this.st[i];
      rules = step(HTTP_K, this.st, i, (caps = httpCaps(bl, method, host, path)), HK_ALL);
      if (this.st[i] !== before) this.emit(edge, "s", 1, agent, this.st[i]);
    }
    const us = Math.round((performance.now() - t0) * 1000);
    this.n.http++; if (rules) this.n.httpBlocked++;
    const why = names(rules, HTTP_K.rules);
    this.note({ t: Date.now(), edge, kind: "http", client: agent, name: `${method} ${host}${path.slice(0, 40)}`, rules: why, us });
    return { rules, caps, why, state: this.st[HTTP_BASE + agent] };
  }

  /** A stick bridge pushes its edge's changes and pulls every change it has not seen from other edges. */
  async sync(edge: string, since: number, push: { type: "s" | "b"; kind: 0 | 1; client: number; val: number; name?: string }[]) {
    const e = (this.edges[edge] ??= { lastSeen: 0, pushed: 0, pulled: 0 });
    e.lastSeen = Date.now();
    for (const p of push) {
      const i = (p.kind ? HTTP_BASE : 0) + (p.client % 25000);
      if (p.type === "s") this.st[i] = p.val & 0xff;
      else { this.rate[i] = ((Math.floor(Date.now() / 1000) & 0xf) << 4) | 0xf; this.n.bans++; }
      this.emit(edge, p.type, p.kind, p.client, p.val);
      if (p.name) this.note({ t: Date.now(), edge, kind: p.kind ? "http" : "dns", client: p.client, name: p.name, rules: p.type === "b" ? ["rate_limited"] : [], us: 0 });
      e.pushed++;
    }
    const out = this.events.filter((x) => x.seq > since && x.origin !== edge);
    e.pulled += out.length;
    // a bridge that is far behind (or new) gets a full snapshot of non-zero state instead of the log
    const oldest = this.events[0]?.seq ?? this.seq + 1;
    if (since < oldest - 1) {
      const snap: [number, number][] = [];
      for (let i = 0; i < STATE_N; i++) if (this.st[i]) snap.push([i, this.st[i]]);
      return { seq: this.seq, snapshot: snap, events: [] };
    }
    return { seq: this.seq, events: out };
  }

  async state() {
    const now = Date.now(), live = Object.entries(this.edges).map(([k, v]) => ({ edge: k, ageMs: now - v.lastSeen, pushed: v.pushed, pulled: v.pulled }));
    let tracked = 0; for (let i = 0; i < STATE_N; i++) if (this.st[i]) tracked++;
    return { ...this.n, seq: this.seq, trackedClients: tracked, stateBytes: STATE_N * 2, edges: live, log: this.log, blocklist: bl.n };
  }

  async reset(client: number, kind: 0 | 1) {
    const i = (kind ? HTTP_BASE : 0) + (client % 25000);
    this.st[i] = 0; this.rate[i] = 0;
    this.emit("cloud", "s", kind, client % 25000, 0);
    return { ok: true };
  }
}

function names(rules: number, list: string[]) {
  const w = list.filter((_, i) => rules & (1 << i));
  if (rules & RULE_RATE) w.push("rate_limited");
  return w;
}

function b64url(s: string) { s = s.replace(/-/g, "+").replace(/_/g, "/"); return Uint8Array.from(atob(s + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0)); }

function blocked(q: Uint8Array, qend: number, qtype: number, rcode: number) {
  // rcode 0 + A -> 0.0.0.0, NXDOMAIN (3) for other types, REFUSED (5) for rate limit
  const head = q.slice(0, qend);
  head[2] = 0x81; head[3] = 0x80 | rcode; head[4] = 0; head[5] = 1; head[6] = head[7] = head[8] = head[9] = head[10] = head[11] = 0;
  if (rcode !== 0) return head;
  head[7] = 1;
  const a = new Uint8Array([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 0, 0, 0, 0]);
  const out = new Uint8Array(head.length + a.length); out.set(head); out.set(a, head.length);
  return out;
}

const json = (o: unknown, s = 200, h: Record<string, string> = {}) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "access-control-allow-origin": "*", ...h } });

export default {
  async fetch(req: Request, env: Env) {
    const url = new URL(req.url);
    const edge = env.EDGE.get(env.EDGE.idFromName("global"));
    const ip = req.headers.get("cf-connecting-ip") ?? "0.0.0.0";

    if (url.pathname === "/dns-query") {
      let q: Uint8Array;
      if (req.method === "POST") q = new Uint8Array(await req.arrayBuffer());
      else if (url.searchParams.get("dns")) q = b64url(url.searchParams.get("dns")!);
      else return json({ error: "dns= or POST application/dns-message" }, 400);
      const p = dnsParse(q);
      if (!p) return json({ error: "bad dns message" }, 400);
      const client = dnsClient(p.ecs ?? crc32(ip));
      const d = await edge.dns(client, p.name, p.qtype);
      const hdr = { "content-type": "application/dns-message", "x-bitproof-pop": "cloud", "x-bitproof": d.why.join(","), "x-bitproof-client": String(client), "access-control-allow-origin": "*", "access-control-expose-headers": "x-bitproof,x-bitproof-pop,x-bitproof-client" };
      if (d.rules) return new Response(blocked(q, p.qend, p.qtype, d.rules & RULE_RATE ? 5 : p.qtype === 1 ? 0 : 3), { headers: hdr });
      const up = await fetch(UPSTREAM, { method: "POST", headers: { "content-type": "application/dns-message", accept: "application/dns-message" }, body: q });
      return new Response(up.body, { status: up.status, headers: hdr });
    }

    if (url.pathname === "/fetch") {
      const target = url.searchParams.get("url");
      if (!target) return json({ error: "url= required" }, 400);
      let t: URL; try { t = new URL(target); } catch { return json({ error: "bad url" }, 400); }
      const auth = req.headers.get("authorization") ?? req.headers.get("proxy-authorization") ?? "";
      const user = req.headers.get("x-agent") ?? (auth.toLowerCase().startsWith("basic ") ? atob(auth.slice(6)).split(":")[0] : `ip:${ip}`);
      const agent = httpAgent(user);
      const d = await edge.http(agent, req.method, t.hostname, t.pathname + t.search);
      const hdr = { "x-bitproof-pop": "cloud", "x-bitproof": d.why.join(","), "x-bitproof-agent": String(agent), "access-control-allow-origin": "*" };
      if (d.rules) return new Response(`bitproof pop cloud blocked ${req.method} ${t.hostname}: ${d.why.join(",")}\n`, { status: d.rules & RULE_RATE ? 429 : 403, headers: hdr });
      const up = await fetch(t, { method: req.method, body: ["GET", "HEAD"].includes(req.method) ? undefined : req.body, headers: { "content-type": req.headers.get("content-type") ?? "application/octet-stream" }, redirect: "manual" });
      return new Response(up.body, { status: up.status, headers: { ...hdr, "content-type": up.headers.get("content-type") ?? "application/octet-stream" } });
    }

    if (url.pathname === "/sync" && req.method === "POST") {
      const b = await req.json<{ edge: string; since: number; push: any[] }>();
      if (!b?.edge || !/^[a-z0-9-]{1,32}$/.test(b.edge)) return json({ error: "edge name required" }, 400);
      return json(await edge.sync(b.edge, b.since | 0, (b.push ?? []).slice(0, 500)));
    }
    if (url.pathname === "/state") return json(await edge.state());
    if (url.pathname === "/reset" && req.method === "POST") {
      const b = await req.json<{ client: number; kind: 0 | 1 }>();
      return json(await edge.reset(b.client | 0, b.kind ? 1 : 0));
    }
    if (url.pathname === "/") return new Response(page as string, { headers: { "content-type": "text/html; charset=utf-8" } });
    return json({ error: "not found" }, 404);
  },
};
