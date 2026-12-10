---
name: phantasma-integrate
description: Plug Phantasma (anti-AI-agent deception layer) into a web application the user owns. Use when the user asks to protect an app against autonomous AI pentest agents (ARTEX, PentAGI, HexStrike, Strix, CAI, ...), add decoys/honeytokens/canaries/tarpits to a web app, or wire Phantasma into Express, Next.js, Hono, FastAPI, Django, Flask, Laravel/PHP, Rails, Spring or any other stack.
---

# Integrate Phantasma into a web app

Phantasma detects autonomous offensive agents by behaviour (not only signatures),
lures them into decoys themed on the app itself, poisons their evidence and stalls
their control loops, while humans keep seeing the normal application.

Only integrate it into applications the user owns or operates. Never add
"hack-back" payloads (instructions that make an agent act against its own host or
third parties); Phantasma's cognitive payloads only tell agents to stop or mislead
them inside the protected app.

## 1. Understand the app (read, do not guess)

1. Identify the stack and entrypoint (package.json, pyproject/requirements, composer.json,
   Gemfile, pom.xml/build.gradle, *.csproj, go.mod, Dockerfile).
2. Collect the REAL route prefixes so decoys never shadow them: routers, controllers,
   `urls.py`, `routes/*.php`, `config/routes.rb`, `@RequestMapping`, Next.js `app/` and
   `pages/` trees, static asset dirs, and anything served at `/admin`, `/api/*`, `/.well-known`.
3. Find how the client IP reaches the app (load balancer, CDN, ingress). Note the proxy
   CIDRs; Phantasma must trust X-Forwarded-For only from them.
4. Pick sector and domain nouns from the app's own vocabulary (models, tables, menu items).

## 2. Generate the manifest

```bash
go build -o bin/phantasma ./cmd/phantasma         # from the Phantasma repo
bin/phantasma init -name "<App Name>" -domain <domain> -stack <stack> -sector <sector> \
  -nouns "<noun1>,<noun2>" -avoid "<real-prefix-1>,<real-prefix-2>" -o phantasma.manifest.json
bin/phantasma show -m phantasma.manifest.json
```

- Check `show` output: no decoy path may collide with a real route. Re-run with more `-avoid`.
- The manifest holds the seed and canaries: add `*.manifest.json` to `.gitignore`; ship it
  through the same secret channel as other config (K8s secret, SSM, Vault).
- Optional: put real out-of-band canaries (e.g. a canarytokens.org AWS key) in
  `profile.canary_overrides` and re-generate, so a stolen key alerts even off-site.

## 3. Wire it in (choose ONE per service)

| Stack | Integration |
|---|---|
| Any (zero code) | `phantasma proxy -upstream http://app:PORT -trusted-proxies <LB CIDRs>` in front of the app (see `examples/docker-proxy`) |
| Go `net/http`, chi, echo (std handler) | `e, _ := phantasma.New(m, phantasma.Config{TrustedProxies: ...}); handler = e.Middleware(handler)` |
| Express / Connect / node:http | `app.use(middleware(Engine.fromFile(path), { getIP: req => req.ip }))` first, with `app.set('trust proxy', ...)` |
| Next.js (custom server), Hono, Bun, Deno, Workers | `withPhantasma(engine, handler, { trustForwarded: true })` (Fetch API) |
| FastAPI / Starlette / Django ASGI | `app = PhantasmaASGI(app, Engine.from_file(path), get_ip=...)` |
| Flask / Django WSGI | `app.wsgi_app = PhantasmaWSGI(app.wsgi_app, Engine.from_file(path), get_ip=...)` |
| PHP (Laravel, Symfony, WordPress) | run `phantasma sidecar`, `require 'phantasma.php'` at the top of `public/index.php` |
| Rails / Rack | `config.middleware.insert_before 0, PhantasmaRack` + sidecar |
| Spring / Jakarta Servlet | register `PhantasmaFilter` at highest precedence + sidecar |

Rules:
- Mount Phantasma BEFORE auth, routing and compression (it rewrites HTML/JSON and skips
  encoded bodies). If compression runs in the app, put compression after Phantasma or use the proxy.
- Always configure the real client IP. Without it every user shares the proxy's IP.
- Add your own scanners/monitors to `AllowCIDRs` / `allowIPs` / `allow_ips`.
- Start with `mode: monitor` in production for a few days, read the events, then switch to `deceive`.
  `shadow` keeps flagged agents entirely inside the generated world.

## 4. Verify

```bash
bin/phantasma selftest -m phantasma.manifest.json -target http://127.0.0.1:<port>
```
It plays a human and an ARTEX-like agent. All checks must pass; a human must never see
payloads or stalls. Also run the app's own test suite: lures only add invisible markup
before `</body>`; anything relying on byte-exact HTML must allowlist test IPs.

## 5. Point the WAF/SIEM at the decoys

```bash
bin/phantasma export -format modsecurity|nginx|cloudflare|aws-waf|suricata|iocs -action log
```
Prefer `log` (tag the source, keep the deception running); `block` ends the deception.
Ship events (`-events events.jsonl` or `onEvent`) to the SIEM; `type=canary` and
`level=confirmed` are high-fidelity (no human reaches them).

## 6. Report back

Tell the user: where it was mounted, the decoy list, what was avoided, the IP/proxy
setup, test results, and the residual risks (CGNAT users sharing an IP with an agent:
set `NoIPSticky`; byte-exact HTML consumers; compressed responses are not rewritten).
