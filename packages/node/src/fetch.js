// Fetch-API adapter: Next.js route handlers / custom servers, Hono, Bun.serve,
// Deno.serve, Cloudflare Workers (with a manifest bundled as JSON).
//
//   export default { fetch: withPhantasma(engine, app.fetch) }
const REWRITABLE = /text\/html|application\/json|text\/plain/i;

/**
 * @param {import('./core.js').Engine} engine
 * @param {(req: Request, ...rest:any[]) => Promise<Response>|Response} handler
 * @param {{getIP?:(req:Request, ...rest:any[])=>string, trustForwarded?:boolean, bodySample?:number}} [opts]
 */
export function withPhantasma(engine, handler, opts = {}) {
  const bodySample = opts.bodySample ?? 8192;
  return async function phantasmaFetch(req, ...rest) {
    let dec, ip = '', ua = '';
    try {
      const url = new URL(req.url);
      const headers = {};
      req.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
      ua = headers['user-agent'] || '';
      ip = opts.getIP ? opts.getIP(req, ...rest)
        : opts.trustForwarded ? (headers['cf-connecting-ip'] || (headers['x-forwarded-for'] || '').split(',')[0].trim() || headers['x-real-ip'] || '')
          : '';
      let body = '';
      if (req.method !== 'GET' && req.method !== 'HEAD' && req.body) {
        try { body = (await req.clone().text()).slice(0, bodySample); } catch { /* ignore */ }
      }
      dec = await engine.decide({ method: req.method, path: url.pathname, query: url.search.slice(1), headers, ip, body });
      dec._path = url.pathname + url.search;
    } catch {
      return handler(req, ...rest);
    }
    if (dec.action === 'respond') {
      if (dec.delayMs) await new Promise((r) => setTimeout(r, dec.delayMs));
      return new Response(dec.status === 204 || dec.status === 302 ? null : dec.body, { status: dec.status, headers: dec.headers });
    }
    const resp = await handler(req, ...rest);
    engine.observe(ip, ua, resp.status);
    if (!(dec.inject_html || dec.robots_append || dec.agent)) return resp;
    try {
      const ct = resp.headers.get('content-type') || '';
      if (resp.headers.get('content-encoding') || (ct && !REWRITABLE.test(ct)) || (!ct && !dec.robots_append && resp.status !== 404)) return resp;
      const h = {};
      resp.headers.forEach((v, k) => { h[k.toLowerCase()] = v; });
      const out = engine.rewrite(dec, resp.status, h, await resp.text());
      delete out.headers['content-length'];
      return new Response(out.body, { status: out.status, headers: out.headers });
    } catch {
      return resp;
    }
  };
}
