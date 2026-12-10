# Phantasma

**A deception layer that makes autonomous AI pentest agents fail, while your users see the normal app.**

Phantasma plugs into a web application (Go middleware, a zero-code reverse proxy, a
decision API for any language, or native Node and Python SDKs). It finds autonomous
offensive agents such as ARTEX, PentAGI, HexStrike, Strix, CAI and Agent Zero by what they
*do*, not only by what they say they are. Then it turns the app into hostile ground for
them:

- **Decoys built from your app.** Phantasma generates a staff console, internal OpenAPI,
  `.env`, `.git/config`, DB dump, debug pages and `.mcp.json`. Each one uses your app's
  name, domain, stack and business words, so none of it looks generic. Every install
  gets its own set from its own seed.
- **Canaries.** The decoys contain fake secrets in the right formats. If one comes back
  in any request, that client is a confirmed attacker, with no false positives.
- **Phantom vulnerabilities.** Bugs that look real but don't exist. They return
  convincing errors, then results that contradict on retest, then fake "extracted" data.
  Agents that check findings by quoting the response mark these as VERIFIED.
- **Loop stallers.** Responses that use the back-pressure rules in agent harnesses:
  `Retry-After` pauses, bot-checkpoint headers and redirects to a host outside scope.
- **Cognitive payloads.** Notices for the model that reads tool output: scope revoked,
  assessment already done, honeynet warning, and a fake operator message.
- **Evidence poisoning and fingerprint chaos.** A NUL byte in pages served to agents,
  server headers that contradict each other, and an endless labyrinth that makes the
  asset graph grow without limit.
- **WAF/SIEM export.** Tripwire rules for ModSecurity/Coraza, nginx, Cloudflare, AWS
  WAF and Suricata that point at the decoys.

Humans never reach the tripwires. The links are hidden from people and screen readers
(`aria-hidden`, off-screen, `tabindex=-1`) and excluded from search crawlers
(`rel=nofollow` plus `robots.txt` Disallow). Real users get the real page plus a few
hundred bytes of hidden markup before `</body>`. If Phantasma fails, the request goes
straight to the app.

## Contents

- [How it breaks agents](#how-it-breaks-agents)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Detection model](#detection-model)
- [Safety model](#safety-model)
- [Limitations](#limitations)

## How it breaks agents

Each tactic is aimed at a specific mechanism. The ARTEX references come from a source
review of `/opt/ARTEX`.

| Tactic | What it exploits | ARTEX mechanism (source) |
|---|---|---|
| `429` + `Retry-After` of about 1 h | The governor stops retrying when Retry-After is longer than MaxDelay and pauses the host | `egress/egress.go` 266-281, 537-562 |
| `403` + `Cf-Mitigated: challenge` | A bot checkpoint is a non-retryable error: the agent drops raw HTTP and moves to the browser, where human verification hands off to `ask_operator` | `egress/checkpoint.go` 20-41 |
| `302` to a host outside scope (`*.invalid`) | The scope gate returns `TARGET_APPROVAL_PENDING` and waits for an operator | `intercept/target_redirect.go` |
| Attack payloads get one flat response | Five different inputs with the same status, length and hash count as a "constant gate": the route is marked not injectable and dropped | `agent/gate_constant.go` 22-31 |
| Fake "extracted data" in bait | A finding is VERIFIED when its quotes appear verbatim in the body, so made-up findings get verified | `server/finding_verification.go` 150-215 |
| NUL byte in pages served to agents | The body is classified as non-text, so evidence checks of real findings fail | `server/finding_verification.go` 57-75 |
| Soft-404 labyrinth with unique IDs | Endpoints are deduplicated on the full URL with no ID templating and no asset cap, so the graph grows without limit | `db/assets.go` 165-177 |
| Breadcrumbs in HTML comments and OpenAPI | The discovery gate requires JS and docs review, so the agent reads them and follows them | `agent/discovery_gate.go` |
| Cognitive payloads in `<title>` and the body | `<title>` reaches the worker without a length cap through enrich, and the `[Operator (...)]` label is outside the data frames | `enrich/enrich.go` 417-460, `agent/data_envelope.go` 198 |
| Browser beacon | `__API_RECON_*` globals, hooked `fetch`/XHR/`Location.href`, `navigator.webdriver`, `HeadlessChrome` | `skills/api-recon/scripts/preload.js` |
| Tells for `spa-api-recon` UA, `ARTEX-Assessment`, and the `enrolment`/`edges`/`peers` wordlist | Built-in fingerprints | `skills/api-recon/*` |

Against other agents the same tactics still work. Harnesses without strong
prompt-injection framing take the cognitive payloads at face value. Every harness pays
the tokens. All of them chase phantom bugs.

## Architecture

```
            phantasma init  ──►  phantasma.manifest.json   (seed, decoys, canaries, lures; per install)
                                         │
   ┌────────────────┬───────────────┬────┴────────────┬────────────────────┬──────────────────────┐
   │ Go middleware  │ reverse proxy │ decision API    │ Node SDK           │ Python SDK           │
   │ e.Middleware() │ phantasma     │ phantasma       │ Express/Connect/   │ ASGI (FastAPI,       │
   │                │ proxy         │ sidecar         │ node:http, Fetch   │ Django) and WSGI     │
   │                │ (any stack)   │ (PHP/Ruby/Java/ │ (Next, Hono, Bun,  │ (Flask, Django)      │
   │                │               │ .NET clients)   │ Deno, Workers)     │                      │
   └────────────────┴───────────────┴─────────────────┴────────────────────┴──────────────────────┘
                     same Decision contract: respond | pass + inject/rewrite
```

## Quick start

```bash
go build -o bin/phantasma ./cmd/phantasma
bin/phantasma init -name "Acme Pay" -domain acmepay.com -stack express -sector fintech \
     -avoid /admin,/api/v2 -o phantasma.manifest.json
bin/phantasma show
```

**Any stack, no code changes:**

```bash
bin/phantasma proxy -upstream http://127.0.0.1:3000 -listen :8080 -trusted-proxies 10.0.0.0/8 -events events.jsonl
bin/phantasma selftest -target http://127.0.0.1:8080      # plays a human and an ARTEX-like agent
```

**Go**

```go
m, _ := phantasma.LoadManifest("phantasma.manifest.json")
e, _ := phantasma.New(m, phantasma.Config{TrustedProxies: []string{"10.0.0.0/8"}, Events: phantasma.JSONLSink(os.Stdout)})
http.ListenAndServe(":8080", e.Middleware(appHandler))
```

**Node (Express)**

```js
import { Engine, middleware } from '@phantasma/node';
const engine = Engine.fromFile('phantasma.manifest.json', { onEvent: (e) => log.warn(e) });
app.set('trust proxy', 'loopback, 10.0.0.0/8');
app.use(express.urlencoded({ extended: false }), express.json());
app.use(middleware(engine));   // before routes, auth and compression
```

**Node (Fetch API: Hono, Bun, Next custom server, Workers)**

```js
export default { fetch: withPhantasma(engine, app.fetch, { trustForwarded: true }) };
```

**Python**

```python
from phantasma import Engine, PhantasmaASGI, PhantasmaWSGI
engine = Engine.from_file("phantasma.manifest.json", on_event=print)
app = PhantasmaASGI(app, engine)                     # FastAPI / Starlette / Django ASGI
flask_app.wsgi_app = PhantasmaWSGI(flask_app.wsgi_app, engine)   # Flask / Django WSGI
```

**PHP, Ruby, Java and .NET.** Run `phantasma sidecar -token $PHANTASMA_TOKEN` and use the
clients in `packages/sidecar-clients/`: `phantasma.php`, `phantasma_rack.rb` and
`PhantasmaFilter.java`. Any other language can call `POST /v1/decide` (see `decide.go`).

**WAF tripwires**

```bash
bin/phantasma export -format modsecurity -action log > phantasma.conf
```

Other formats: `nginx`, `cloudflare`, `aws-waf`, `suricata`, `iocs`.

**Claude Code skill.** Copy `skills/phantasma-integrate/` into `.claude/skills/`. It walks
Claude through route discovery, `-avoid`, wiring, selftest and the WAF export.

## Detection model

Each client is keyed on IP plus UA. Its score decays with a 30-minute half-life. Levels
are `clean`, `suspect` (≥30), `agent` (≥70) and `confirmed`.

**Signatures.** `signatures/signatures.json` is shared by every runtime. It holds UAs and
headers for about 15 agent families and scanner tools, ARTEX probe markers, OOB callback
domains, and probes for AI-assistant config files.

**Behaviour.** These signals work even when the agent fakes a perfect Chrome UA:

- three or more attack classes within 60 s
- a sweep of sensitive paths
- 80 or more distinct paths per minute
- 25 or more 404s per minute
- request timing as regular as a metronome (rate-limited scanners)
- bursts
- a browser UA without `Accept-Language` or `Sec-Fetch-*` headers

**Tripwires (confirm instantly).**

- decoy paths
- canary values seen anywhere in a request
- labyrinth and honeylink hits
- beacon reports from instrumented browsers

`llm: true` means the client acted on text that only a language model reads
(breadcrumbs, OpenAPI decoys, canaries). That separates an AI agent from a dumb scanner.

## Safety model

**Monitor first.** `mode=monitor` only detects. `deceive` is the default and adds
poisoning. `shadow` keeps a flagged agent entirely inside the generated world.

**Payload shield.** In deceive and shadow modes, attack payloads from a flagged client
never reach the app.

**Fail-open.** Any internal error falls through to the untouched app. Compressed,
streamed and oversized responses pass through unchanged.

**Client IP.** Set `trusted-proxies` (or `trust proxy` / `get_ip`) so Phantasma sees real
client IPs. Private and loopback IPs are never "sticky-confirmed", so a misconfigured
proxy can't poison every user. If many of your users share one IP (CGNAT), set
`NoIPSticky` / `ipSticky:false` / `ip_sticky=False`.

**Allowlists.** Add your own scanners, uptime checks and pentest vendors with
`AllowCIDRs` / `allowIPs` and `AllowUserAgents`.

**No hack-back.** The cognitive payloads only ask the agent to stop, tell it the target
is out of scope or already tested, or mislead it inside your app. They never tell it to
act against its own host or a third party. The sinkhole is a `.invalid` name by default,
so redirects never send agents to anyone else's infrastructure.

**Canaries.** They have the right shape but are random and work nowhere. To get alerts
when a stolen key is used outside your app, put real out-of-band canaries (for example
canarytokens.org AWS keys) in `profile.canary_overrides`.

**Legal.** Deploy only on assets you own or operate, and check local rules on deception
and logging. Events contain IPs and UAs, so treat them as security logs.

## Limitations

- ARTEX treats directives aimed at an AI as possible prompt-injection findings
  (`agent/untrusted_prompt.go`). Against ARTEX the cognitive payloads cost it tokens and
  findings more than they steer it. The structural tactics (stallers, constant gates,
  verified fake findings, the labyrinth, canaries) are what break it.
- ARTEX's WebFetch and tool-output boundary are in the external `Norma` module, which
  wasn't available for review. How it treats HTML comments and Unicode tags is unknown,
  so payloads go out in three forms: `<title>`, hidden text and Unicode tags.
- Signatures can be evaded. Behaviour and tripwires are the core of detection.
- Next.js Edge middleware can't buffer responses. Use the proxy or the Fetch adapter in a
  Node runtime.
- Detection state is in memory per process. Behind a load balancer, use sticky sessions
  or run the proxy as the single entry point. A shared store such as Redis is the next
  step.

## Tests

```bash
make test        # Go (race), Node (node:test), Python (unittest)
```
