// bitproof demo Worker. This is the integration pattern the README shows:
// one Durable Object per agent session holds 8 bytes of guard state.
import { DurableObject } from "cloudflare:workers";
import { createGuard, type GuardState } from "../src/index.ts";
import policy from "./policy.json";
import guardWasm from "./guard.wasm"; // built by: bitproof build demo/policy.json demo/guard.wasm

// Workers forbid runtime wasm compile, so pass the prebuilt module.
// createGuard re-proves the policy and checks the module on all 256 inputs at startup.
const guard = createGuard(policy, { module: guardWasm });

export class Session extends DurableObject {
  async check(uses: string[]) {
    const state = (await this.ctx.storage.get<GuardState>("s")) ?? guard.initial();
    const v = guard.check(state, uses);
    if (v.allow) await this.ctx.storage.put("s", v.state);
    return v;
  }
  async reset() {
    await this.ctx.storage.deleteAll();
  }
}

interface Env {
  ASSETS: Fetcher;
  SESSION: DurableObjectNamespace<Session>;
}

export default {
  async fetch(req: Request, env: Env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(req);

    if (url.pathname === "/api/policy") {
      return Response.json({ policy, capabilities: guard.capabilities, proof: guard.proof });
    }

    const id = url.searchParams.get("session") ?? "";
    if (!/^[a-z0-9-]{1,40}$/.test(id)) return Response.json({ error: "session must match [a-z0-9-]{1,40}" }, { status: 400 });
    const session = env.SESSION.get(env.SESSION.idFromName(id));

    if (url.pathname === "/api/reset") {
      await session.reset();
      return Response.json({ ok: true });
    }
    if (url.pathname === "/api/check") {
      const uses = (url.searchParams.get("uses") ?? "").split(",").filter(Boolean);
      try {
        const v = await session.check(uses);
        return Response.json({ ...v, colo: (req as any).cf?.colo ?? null });
      } catch (e) {
        return Response.json({ error: (e as Error).message }, { status: 400 });
      }
    }
    return Response.json({ error: "not found" }, { status: 404 });
  },
};
