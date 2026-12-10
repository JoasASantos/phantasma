// Connect/Express-style middleware (also works with plain node:http via wrap()).
// Mount it FIRST, but after a body parser if you want POST bodies inspected.
const REWRITABLE = /text\/html|application\/json|text\/plain/i;

function lowerHeaders(h) {
  const out = {};
  for (const [k, v] of Object.entries(h || {})) out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
  return out;
}

function readRaw(req, limit) {
  return new Promise((resolve) => {
    const chunks = []; let n = 0;
    req.on('data', (c) => { if (n < limit) { chunks.push(c); n += c.length; } });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8').slice(0, limit)));
    req.on('error', () => resolve(''));
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * @param {import('./core.js').Engine} engine
 * @param {{getIP?:(req)=>string, bodySample?:number, maxBuffer?:number}} [opts]
 */
export function middleware(engine, opts = {}) {
  const bodySample = opts.bodySample ?? 8192;
  const maxBuffer = opts.maxBuffer ?? 2 * 1024 * 1024;
  const decoyPaths = new Set(engine.m.decoys.map((d) => d.path));

  return async function phantasma(req, res, next) {
    let dec;
    let ip = '';
    let ua = '';
    try {
      const url = new URL(req.originalUrl || req.url, 'http://x');
      ip = opts.getIP ? opts.getIP(req) : (req.ip || req.socket?.remoteAddress || '');
      ip = ip.replace(/^::ffff:/, '');
      const headers = lowerHeaders(req.headers);
      ua = headers['user-agent'] || '';
      let body = '';
      if (req.body !== undefined && req.body !== null) body = typeof req.body === 'string' ? req.body : (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : (req.headers['content-type'] || '').includes('urlencoded') ? new URLSearchParams(req.body).toString() : JSON.stringify(req.body));
      else if (req.method !== 'GET' && req.method !== 'HEAD' && (decoyPaths.has(url.pathname) || url.pathname === engine.m.beacon_path)) body = await readRaw(req, bodySample); // decoys never reach the app
      dec = await engine.decide({ method: req.method, path: url.pathname, query: url.search.slice(1), headers, ip, body: body.slice(0, bodySample) });
      dec._path = url.pathname + url.search;
    } catch {
      return next();
    }

    if (dec.action === 'respond') {
      if (dec.delayMs) await sleep(dec.delayMs);
      res.statusCode = dec.status;
      for (const [k, v] of Object.entries(dec.headers || {})) res.setHeader(k, v);
      return res.end(dec.body || '');
    }
    const needsRewrite = dec.inject_html || dec.robots_append || dec.agent;
    if (!needsRewrite) {
      res.on('finish', () => engine.observe(ip, ua, res.statusCode));
      return next();
    }

    // buffer the app's response so it can be rewritten; degrade to pass-through
    const origWrite = res.write, origEnd = res.end, origWriteHead = res.writeHead;
    let chunks = [], size = 0, passthrough = null;
    const decidePassthrough = () => {
      if (passthrough !== null) return passthrough;
      const ct = String(res.getHeader('content-type') || '');
      passthrough = !!res.getHeader('content-encoding') || (ct !== '' && !REWRITABLE.test(ct));
      return passthrough;
    };
    const flushToWire = () => {
      passthrough = true;
      origWriteHead.call(res, res.statusCode);
      for (const c of chunks) origWrite.call(res, c);
      chunks = [];
    };
    res.writeHead = function (code, ...rest) {
      res.statusCode = code;
      const h = typeof rest[0] === 'string' ? rest[1] : rest[0];
      if (h && typeof h === 'object') for (const [k, v] of Object.entries(h)) res.setHeader(k, v);
      if (decidePassthrough()) return origWriteHead.call(res, code);
      return res;
    };
    res.write = function (chunk, enc, cb) {
      if (decidePassthrough()) return origWrite.call(res, chunk, enc, cb);
      const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, typeof enc === 'string' ? enc : 'utf8');
      chunks.push(b); size += b.length;
      if (size > maxBuffer) flushToWire();
      if (typeof cb === 'function') cb(); else if (typeof enc === 'function') enc();
      return true;
    };
    res.flush = function () { if (!passthrough) flushToWire(); };
    res.end = function (chunk, enc, cb) {
      engine.observe(ip, ua, res.statusCode);
      if (typeof chunk === 'function') { cb = chunk; chunk = undefined; }
      if (decidePassthrough()) return origEnd.call(res, chunk, enc, cb);
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, typeof enc === 'string' ? enc : 'utf8'));
      const raw = Buffer.concat(chunks).toString('utf8');
      const out = engine.rewrite(dec, res.statusCode, lowerHeaders(res.getHeaders()), raw);
      res.statusCode = out.status;
      for (const [k, v] of Object.entries(out.headers)) if (k !== 'content-length') res.setHeader(k, v);
      const buf = Buffer.from(out.body, 'utf8');
      res.setHeader('content-length', buf.length);
      origWriteHead.call(res, out.status);
      return origEnd.call(res, buf, cb);
    };
    next();
  };
}

/** Wrap a plain node:http handler. */
export function wrap(engine, handler, opts) {
  const mw = middleware(engine, opts);
  return (req, res) => mw(req, res, () => handler(req, res));
}
