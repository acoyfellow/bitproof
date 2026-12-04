// Real Cloudflare Worker running locally on workerd, fronted by the $15 ESP32 PoP sticks.
let hits = 0;

export default {
  async fetch(request) {
    hits++;
    const url = new URL(request.url);
    const host = request.headers.get("host") || url.host;
    const pop = request.headers.get("x-bitproof-pop") || "direct";
    const stickUs = request.headers.get("x-bitproof-us") || "-";

    if (url.pathname === "/json") {
      return Response.json({
        ok: true,
        runtime: "workerd (local)",
        host,
        path: url.pathname,
        clearedByPop: pop,
        stickDecisionUs: stickUs,
        hits,
        now: new Date().toISOString(),
      });
    }

    const html = `<!doctype html>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${host} · workerd</title>
<style>
  body { font: 15px/1.6 system-ui, sans-serif; max-width: 42rem; margin: 2rem auto; padding: 0 1rem; color: #18181b; }
  code, pre { font: 13px ui-monospace, Menlo, monospace; background: #f4f4f2; border-radius: 6px; }
  code { padding: 2px 5px; } pre { padding: .8rem; overflow: auto; }
  .pill { display: inline-block; background: #F38020; color: #fff; font: 600 12px ui-monospace, monospace; padding: 2px 8px; border-radius: 99px; }
</style>
<span class="pill">workerd + esp32 pop ${pop}</span>
<h1>${host}</h1>
<p>Real <code>workerd</code> Worker running locally on Mac, fronted by a $15 ESP32 PoP (decision: <code>${stickUs} us</code>).</p>
<pre>${JSON.stringify({ host, path: url.pathname, clearedByPop: pop, stickDecisionUs: stickUs, hits }, null, 2)}</pre>
`;
    return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "x-powered-by": "workerd-local" } });
  },
};
