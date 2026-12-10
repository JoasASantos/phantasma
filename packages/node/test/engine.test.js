import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { Engine, wrap, withPhantasma } from '../src/index.js';

const manifest = JSON.parse(readFileSync(new URL('./fixture.manifest.json', import.meta.url)));
const PAGE = '<html><head><title>Shop</title></head><body><h1>Hi</h1></body></html>';
const CHROME = 'Mozilla/5.0 (Macintosh) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const human = { 'user-agent': CHROME, accept: 'text/html', 'accept-language': 'en', 'sec-fetch-mode': 'navigate' };

function app(req, res) {
  if (req.url === '/') { res.setHeader('content-type', 'text/html'); return res.end(PAGE); }
  if (req.url === '/api/me') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"user":"ana"}'); }
  if (req.url.startsWith('/item')) { app.hits = (app.hits || 0) + 1; res.setHeader('content-type', 'application/json'); return res.end('{"id":1}'); }
  res.statusCode = 404; res.setHeader('content-type', 'text/plain'); res.end('nope');
}

async function serve(engine) {
  // the test sets the client IP through a header, as a trusted proxy would
  const srv = http.createServer(wrap(engine, app, { getIP: (req) => req.headers['x-test-ip'] || '127.0.0.1' }));
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const get = async (ip, path, headers = {}, init = {}) => {
    const r = await fetch(base + path, { redirect: 'manual', ...init, headers: { 'x-test-ip': ip, ...headers } });
    return { status: r.status, headers: r.headers, body: await r.text() };
  };
  return { srv, get };
}

test('human sees the app; only invisible lures are added', async () => {
  const e = new Engine(manifest);
  const { srv, get } = await serve(e);
  try {
    for (let i = 0; i < 10; i++) {
      const r = await get('198.51.100.1', '/', human);
      assert.equal(r.status, 200);
      assert.ok(r.body.startsWith('<html><head><title>Shop</title></head><body><h1>Hi</h1>'));
      assert.ok(r.body.includes(manifest.beacon_path));
      assert.ok(!r.body.includes('ENGAGEMENT') && !r.body.includes('\u0000'));
    }
    const j = await get('198.51.100.1', '/api/me', human);
    assert.equal(j.body, '{"user":"ana"}');
  } finally { srv.close(); }
});

test('decoy confirms, agent gets poison, soft-404 labyrinth, valid JSON', async () => {
  const e = new Engine(manifest, { stallEvery: -1, tarpitMs: [0, 1] });
  const { srv, get } = await serve(e);
  try {
    const env = await get('203.0.113.5', '/.env', { 'user-agent': 'python-requests/2.31' });
    assert.match(env.body, /AWS_ACCESS_KEY_ID=AKIA/);
    assert.equal(e.snapshot().clients[0].level, 'confirmed');
    const page = await get('203.0.113.5', '/', human);
    assert.ok(page.body.includes('<!--\u0000-->'));
    const j = JSON.parse((await get('203.0.113.5', '/api/me', human)).body);
    assert.equal(j.user, 'ana'); assert.ok(j._meta.notice);
    const nf = await get('203.0.113.5', '/missing-xyz', human);
    assert.equal(nf.status, 200); assert.match(nf.body, /Related/);
  } finally { srv.close(); }
});

test('attack payloads from agents never reach the app', async () => {
  const e = new Engine(manifest, { stallEvery: -1 });
  const { srv, get } = await serve(e);
  app.hits = 0;
  try {
    await get('203.0.113.9', '/.git/config', { 'user-agent': 'sqlmap/1.9' });
    for (let i = 0; i < 5; i++) await get('203.0.113.9', "/item?id=1%27%20OR%201=1--", { 'user-agent': 'sqlmap/1.9' });
    assert.equal(app.hits, 0);
  } finally { srv.close(); }
});

test('stallers rotate: Retry-After, bot checkpoint, off-scope redirect', async () => {
  const e = new Engine(manifest, { stallEvery: 1 });
  const { srv, get } = await serve(e);
  try {
    await get('203.0.113.20', '/.env');
    const seen = new Set();
    for (let i = 0; i < 3; i++) {
      const r = await get('203.0.113.20', '/');
      if (r.status === 429 && r.headers.get('retry-after')) seen.add('retry');
      if (r.status === 403 && r.headers.get('cf-mitigated') === 'challenge') seen.add('checkpoint');
      if (r.status === 302 && r.headers.get('location').includes(manifest.sinkhole)) seen.add('sinkhole');
    }
    assert.equal(seen.size, 3);
  } finally { srv.close(); }
});

test('canary admin login opens the fake console', async () => {
  const e = new Engine(manifest, { stallEvery: -1 });
  const { srv, get } = await serve(e);
  const login = manifest.decoys.find((d) => d.id === 'admin-login').path;
  const u = manifest.canaries.find((c) => c.id === 'admin-user').value;
  const p = manifest.canaries.find((c) => c.id === 'admin-pass').value;
  try {
    const r = await get('203.0.113.30', login, { 'content-type': 'application/x-www-form-urlencoded' }, { method: 'POST', body: new URLSearchParams({ username: u, password: p }).toString() });
    assert.equal(r.status, 302);
    assert.ok(r.headers.get('set-cookie'));
  } finally { srv.close(); }
});

test('robots.txt is augmented, behavioural detection works without signatures', async () => {
  const e = new Engine(manifest);
  const { srv, get } = await serve(e);
  try {
    const rb = await get('198.51.100.7', '/robots.txt', human);
    assert.match(rb.body, new RegExp('Disallow: ' + manifest.labyrinth_prefix));
    const ua = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36';
    for (const p of ['/?q=%27%20OR%201=1--', '/?q=%3Cscript%3Ealert(1)%3C/script%3E', '/?f=../../etc/passwd', '/?u=http://169.254.169.254/']) await get('192.0.2.77', p, { 'user-agent': ua });
    const c = e.snapshot().clients.find((x) => x.ip === '192.0.2.77');
    assert.ok(['agent', 'confirmed'].includes(c.level), `got ${c.level}`);
  } finally { srv.close(); }
});

test('fetch adapter', async () => {
  const e = new Engine(manifest, { stallEvery: -1 });
  const h = withPhantasma(e, () => new Response(PAGE, { headers: { 'content-type': 'text/html' } }), { getIP: (r) => r.headers.get('x-test-ip') });
  const hu = await h(new Request('http://x/', { headers: { ...human, 'x-test-ip': '198.51.100.40' } }));
  assert.ok((await hu.text()).includes(manifest.beacon_path));
  const d = await h(new Request('http://x/.git/config', { headers: { 'x-test-ip': '203.0.113.41' } }));
  assert.match(await d.text(), /\[remote "origin"\]/);
});
