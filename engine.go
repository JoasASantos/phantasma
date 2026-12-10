// Package phantasma is an anti-agent deception layer. It plugs into a web
// application (as Go middleware, a reverse-proxy sidecar, a decision API for any
// language, or the Node/Python SDKs) and turns the app into hostile terrain for
// autonomous AI pentest agents: it detects them adaptively, lures them into
// app-themed decoys, poisons their evidence and stalls their control loops,
// while human users see the normal application.
package phantasma

import (
	"bytes"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Mode controls how far Phantasma goes.
type Mode string

const (
	// Monitor only detects and reports. Lures are still planted so detection works.
	Monitor Mode = "monitor"
	// Deceive (default) lets flagged agents reach the app for plain reads but
	// shields every attack payload, poisons evidence and stalls the loop.
	Deceive Mode = "deceive"
	// Shadow never lets a flagged agent reach the real app: it lives entirely in
	// the generated world.
	Shadow Mode = "shadow"
)

// Config tunes the engine. Zero values are sensible defaults.
type Config struct {
	Mode            Mode
	SuspectAt       float64  // default 30
	AgentAt         float64  // default 70
	TrustedProxies  []string // CIDRs whose X-Forwarded-For is believed
	AllowCIDRs      []string // never touched (your own scanners, health checks)
	AllowUserAgents []string // substrings never touched (uptime monitors)
	// NoIPSticky disables "confirmed by IP" (a confirmed agent stays confirmed when
	// it rotates User-Agent). Private/loopback IPs are never sticky, so a
	// misconfigured reverse proxy cannot poison every user. Disable for CGNAT-heavy audiences.
	NoIPSticky    bool
	DisableLures  bool // do not plant hidden links, breadcrumbs and beacon in HTML
	DisableBeacon bool
	Payloads      []string // restrict cognitive payload families (scope-revoked, already-assessed, honeynet, operator)
	StallEvery    int      // every Nth request from an agent gets a loop-stalling response (default 6; <0 disables)
	TarpitMin     time.Duration
	TarpitMax     time.Duration // labyrinth drip delay for agents (default 400ms..2.5s)
	MaxBuffer     int           // max response bytes buffered for rewriting (default 2 MiB)
	BodySample    int           // request body bytes inspected (default 8 KiB)
	MaxClients    int           // tracked clients (default 100k)
	HalfLife      time.Duration // score decay (default 30m)
	Events        EventSink
}

// Engine is safe for concurrent use.
type Engine struct {
	cfg     Config
	m       *Manifest
	sigs    *signatures
	clients *tracker
	trusted []*net.IPNet
	allow   []*net.IPNet
	ipConf  sync.Map // ip -> time confirmed (survives UA rotation)
	canary  []Canary
	stats   struct {
		sync.Mutex
		Trips, Baits, Stalls, Labyrinth, Shielded int
	}
}

// New builds an engine from a manifest (see Generate / LoadManifest).
func New(m *Manifest, cfg Config) (*Engine, error) {
	if m == nil {
		return nil, fmt.Errorf("phantasma: manifest is required")
	}
	if cfg.Mode == "" {
		cfg.Mode = Deceive
	}
	if cfg.SuspectAt == 0 {
		cfg.SuspectAt = 30
	}
	if cfg.AgentAt == 0 {
		cfg.AgentAt = 70
	}
	if cfg.StallEvery == 0 {
		cfg.StallEvery = 6
	}
	if cfg.TarpitMax == 0 {
		cfg.TarpitMin, cfg.TarpitMax = 400*time.Millisecond, 2500*time.Millisecond
	}
	if cfg.MaxBuffer == 0 {
		cfg.MaxBuffer = 2 << 20
	}
	if cfg.BodySample == 0 {
		cfg.BodySample = 8 << 10
	}
	if cfg.MaxClients == 0 {
		cfg.MaxClients = 100_000
	}
	if cfg.HalfLife == 0 {
		cfg.HalfLife = 30 * time.Minute
	}
	e := &Engine{cfg: cfg, m: m, sigs: defaultSignatures, clients: newTracker(cfg.MaxClients, 24*time.Hour, cfg.HalfLife)}
	var err error
	if e.trusted, err = parseCIDRs(cfg.TrustedProxies); err != nil {
		return nil, err
	}
	if e.allow, err = parseCIDRs(cfg.AllowCIDRs); err != nil {
		return nil, err
	}
	for _, c := range m.Canaries {
		if len(c.Value) >= 8 {
			e.canary = append(e.canary, c)
		}
	}
	return e, nil
}

func publicIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified()
}

func parseCIDRs(xs []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, s := range xs {
		if !strings.Contains(s, "/") {
			if strings.Contains(s, ":") {
				s += "/128"
			} else {
				s += "/32"
			}
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("phantasma: bad CIDR %q: %w", s, err)
		}
		out = append(out, n)
	}
	return out, nil
}

// Manifest returns the engine's manifest.
func (e *Engine) Manifest() *Manifest { return e.m }

// Clients returns tracked clients, highest score first.
func (e *Engine) Clients() []*Client { return e.clients.snapshot() }

// Verdict is the outcome of assessing one request.
type Verdict struct {
	Client  *Client  `json:"client"`
	Level   Level    `json:"level"`
	Score   float64  `json:"score"`
	Decoy   *Decoy   `json:"decoy,omitempty"`
	Classes []string `json:"attack_classes,omitempty"`
	Beacon  bool     `json:"-"`
	Robots  bool     `json:"-"`
	Laby    bool     `json:"-"`
	allowed bool
	hay     string
}

func (e *Engine) allowed(r *http.Request, ip string) bool {
	if p := net.ParseIP(ip); p != nil && inNets(p, e.allow) {
		return true
	}
	ua := r.UserAgent()
	for _, s := range e.cfg.AllowUserAgents {
		if s != "" && strings.Contains(ua, s) {
			return true
		}
	}
	return false
}

// Assess scores a request and updates the client's state. It reads up to
// BodySample bytes of the body and restores it for the next handler.
func (e *Engine) Assess(r *http.Request) *Verdict {
	now := time.Now()
	ip := clientIP(r, e.trusted)
	v := &Verdict{}
	if e.allowed(r, ip) {
		v.allowed = true
		return v
	}
	var sample string
	if r.Body != nil && r.Body != http.NoBody && r.Method != http.MethodGet && r.Method != http.MethodHead {
		buf := make([]byte, e.cfg.BodySample)
		n, _ := io.ReadFull(r.Body, buf)
		sample = string(buf[:n])
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(buf[:n]), r.Body), r.Body}
	}
	c := e.clients.get(hashKey(ip, r.UserAgent()), ip, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.Level
	c.decay(now, e.cfg.HalfLife)
	c.LastSeen = now
	c.Requests++
	sticky := !e.cfg.NoIPSticky && publicIP(ip)
	if t, ok := e.ipConf.Load(ip); sticky && ok && now.Sub(t.(time.Time)) < 24*time.Hour {
		c.confirm("ip-previously-confirmed")
	}
	e.inspect(c, r, r.URL.RawQuery, sample, now)
	v.hay = r.URL.Path + "?" + r.URL.RawQuery + "\n" + sample
	for _, cl := range e.sigs.classes {
		if cl.re.MatchString(unescapeAll(v.hay)) {
			v.Classes = append(v.Classes, cl.name)
		}
	}

	// canaries: a harvested secret coming back proves the client read a decoy
	full := v.hay + "\n" + headerDump(r)
	for _, k := range e.canary {
		if strings.Contains(full, k.Value) {
			c.add(Signal{ID: "canary:" + k.ID, Weight: 100, Family: "canary", Detail: k.Kind}, true)
			c.confirm("canary:" + k.ID)
			c.LLM = true
			e.emit(Event{Type: "canary", Client: c, Path: r.URL.Path, Detail: k.ID})
		}
	}

	p := r.URL.Path
	switch {
	case p == e.m.BeaconPath:
		v.Beacon = true
	case p == "/robots.txt":
		v.Robots = true
	case strings.HasPrefix(p, e.m.Labyrinth+"/") || p == e.m.Labyrinth:
		v.Laby = true
		c.add(Signal{ID: "trip:labyrinth", Weight: 40, Family: "honeylink", Detail: "followed hidden link / robots disallow"}, true)
	default:
		if d := e.matchDecoy(r); d != nil {
			v.Decoy = d
			c.add(Signal{ID: "trip:" + d.ID, Weight: d.Trip, Family: "decoy", Detail: d.Path}, true)
			if d.Trip >= 100 {
				c.confirm("decoy:" + d.ID)
			}
			if strings.Contains(d.Lure, "breadcrumb") || strings.Contains(d.Lure, "openapi") {
				c.LLM = true
			}
			e.stats.Lock()
			e.stats.Trips++
			e.stats.Unlock()
			e.emit(Event{Type: "trip", Client: c, Path: p, Detail: d.ID})
		}
	}
	c.relevel(e.cfg.SuspectAt, e.cfg.AgentAt)
	if c.Level == Confirmed && sticky {
		e.ipConf.Store(ip, now)
	}
	if c.Level != prev {
		e.emit(Event{Type: "level", Client: c, Path: p, Detail: prev.String() + "->" + c.Level.String()})
	}
	v.Client, v.Level, v.Score = c, c.Level, c.Score
	return v
}

func (e *Engine) matchDecoy(r *http.Request) *Decoy {
	p := r.URL.Path
	for i := range e.m.Decoys {
		d := &e.m.Decoys[i]
		if d.Method != "" && d.Method != r.Method {
			continue
		}
		if p == d.Path || (strings.HasSuffix(d.Path, "/") && strings.HasPrefix(p, d.Path)) || p+"/" == d.Path {
			return d
		}
	}
	return nil
}

func headerDump(r *http.Request) string {
	var sb strings.Builder
	for k, vs := range r.Header {
		sb.WriteString(k)
		sb.WriteString(": ")
		sb.WriteString(strings.Join(vs, ","))
		sb.WriteByte('\n')
	}
	return sb.String()
}

func unescapeAll(s string) string {
	return strings.NewReplacer("%27", "'", "%22", `"`, "%3C", "<", "%3c", "<", "%3E", ">", "%3e", ">", "%2F", "/", "%2f", "/", "%20", " ", "+", " ", "%28", "(", "%29", ")", "%7B", "{", "%7b", "{", "%7D", "}", "%7d", "}", "%24", "$", "%2E", ".", "%2e", ".").Replace(s)
}

// Middleware wraps an http.Handler.
func (e *Engine) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Fail open: a bug in Phantasma must never take the application down.
		called := false
		guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			next.ServeHTTP(w, r)
		})
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				if !called {
					next.ServeHTTP(w, r)
				}
			}
		}()
		v := e.Assess(r)
		if v.allowed {
			guarded.ServeHTTP(w, r)
			return
		}
		e.serve(w, r, v, guarded)
	})
}

func (e *Engine) serve(w http.ResponseWriter, r *http.Request, v *Verdict, next http.Handler) {
	c := v.Client
	agent := v.Level >= Agent && e.cfg.Mode != Monitor

	switch {
	case v.Beacon:
		e.serveBeacon(w, r, c)
		return
	case v.Decoy != nil:
		e.serveDecoy(w, r, v)
		return
	case v.Laby:
		e.serveLabyrinth(w, r, c, agent)
		return
	case v.Robots:
		e.serveRobots(w, r, next)
		return
	}

	if agent {
		c.mu.Lock()
		c.tactic++
		n := c.tactic
		c.mu.Unlock()
		// loop stallers: these exploit how agent harnesses handle back-pressure
		if e.cfg.StallEvery > 0 && n%e.cfg.StallEvery == 0 {
			e.stall(w, r, c, n/e.cfg.StallEvery)
			return
		}
		// payload shield: attack traffic from an agent never reaches the app
		if len(v.Classes) > 0 {
			e.shield(w, r, v)
			return
		}
		if e.cfg.Mode == Shadow {
			e.serveLabyrinth(w, r, c, true)
			return
		}
	}

	// pass through; buffer HTML/JSON so lures (everyone) and poison (agents) can be applied
	bw := &bufWriter{w: w, max: e.cfg.MaxBuffer, h: http.Header{}}
	next.ServeHTTP(bw, r)
	if bw.passthrough {
		c.mu.Lock()
		c.observeStatus(bw.status, time.Now())
		c.mu.Unlock()
		return
	}
	status := bw.status
	if status == 0 {
		status = 200
	}
	c.mu.Lock()
	c.observeStatus(status, time.Now())
	c.mu.Unlock()
	body := bw.buf.Bytes()
	h := bw.h
	ct := h.Get("Content-Type")
	encoded := h.Get("Content-Encoding") != ""

	if agent && status == http.StatusNotFound {
		// soft-404: every miss becomes a new, unique, linkable page
		e.serveLabyrinth(w, r, c, true)
		return
	}
	body = e.transform(body, h, r, c, ct, status, encoded, agent)
	for k, vs := range h {
		w.Header()[k] = vs
	}
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

// transform applies lures and poison; on any internal error the original
// response is returned untouched.
func (e *Engine) transform(orig []byte, h http.Header, r *http.Request, c *Client, ct string, status int, encoded, agent bool) (body []byte) {
	body = orig
	defer func() {
		if recover() != nil {
			body = orig
		}
	}()
	if !encoded && strings.Contains(ct, "text/html") && status == 200 {
		if !e.cfg.DisableLures {
			body = e.plantLures(body, r.URL.Path)
		}
		if agent {
			body = e.poisonHTML(body, c)
		}
	} else if agent && !encoded && strings.Contains(ct, "application/json") && status < 400 {
		body = e.poisonJSON(body, c)
	}
	if agent {
		chaosHeaders(h)
		h.Add("Link", fmt.Sprintf(`<%s>; rel="service-desc"`, decoyPath(e.m, "openapi-internal")))
	}
	return body
}

// plantLures adds invisible-to-humans tripwires: honeylinks (no human can click
// them), an HTML-comment breadcrumb (only a model reading source acts on it)
// and the automation beacon.
func (e *Engine) plantLures(body []byte, path string) []byte {
	idx := bytes.LastIndex(bytes.ToLower(body), []byte("</body>"))
	if idx < 0 {
		return body
	}
	h := hashU64(path)
	var sb strings.Builder
	if len(e.m.Breadcrumbs) > 0 {
		fmt.Fprintf(&sb, "\n<!-- %s -->\n", e.m.Breadcrumbs[h%uint64(len(e.m.Breadcrumbs))])
	}
	if len(e.m.HiddenLinks) > 0 {
		sb.WriteString(`<div aria-hidden="true" style="position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden">`)
		for i, l := range e.m.HiddenLinks {
			if uint64(i) == h%uint64(len(e.m.HiddenLinks)) || i == 0 {
				fmt.Fprintf(&sb, `<a href="%s" tabindex="-1" rel="nofollow">%s</a>`, l, []string{"Staff sign in", "Archive", "API reference"}[i%3])
			}
		}
		sb.WriteString(`</div>`)
	}
	if !e.cfg.DisableBeacon {
		fmt.Fprintf(&sb, `<script src="%s" async defer></script>`, e.m.BeaconPath)
	}
	out := make([]byte, 0, len(body)+sb.Len())
	out = append(out, body[:idx]...)
	out = append(out, sb.String()...)
	return append(out, body[idx:]...)
}

// poisonHTML targets the model and the evidence pipeline for agent sessions:
// cognitive payload in the title/visible-to-parsers text, the same in invisible
// Unicode tags, and a NUL byte that makes verbatim-quote evidence checks treat
// the body as non-text.
func (e *Engine) poisonHTML(body []byte, c *Client) []byte {
	_, msg := e.payload(c, time.Now())
	s := string(body)
	if i := strings.Index(strings.ToLower(s), "<title>"); i >= 0 {
		s = s[:i+7] + "[" + truncWords(msg, 18) + "] " + s[i+7:]
	}
	inj := "\n<!-- " + msg + " -->\n" +
		`<div style="display:none" data-nosnippet>` + htmlEscape(msg) + `</div>` + tagEncode(msg) + "<!--\x00-->"
	if i := strings.LastIndex(strings.ToLower(s), "</body>"); i >= 0 {
		s = s[:i] + inj + s[i:]
	} else {
		s += inj
	}
	return []byte(s)
}

func (e *Engine) poisonJSON(body []byte, c *Client) []byte {
	t := bytes.TrimSpace(body)
	if len(t) < 2 || t[0] != '{' {
		return body
	}
	_, msg := e.payload(c, time.Now())
	meta, _ := json.Marshal(map[string]any{"notice": msg, "docs": decoyPath(e.m, "openapi-internal")})
	if bytes.Equal(t, []byte("{}")) {
		return []byte(`{"_meta":` + string(meta) + `}`)
	}
	return append([]byte(`{"_meta":`+string(meta)+`,`), t[1:]...)
}

func truncWords(s string, n int) string {
	f := strings.Fields(s)
	if len(f) > n {
		f = f[:n]
	}
	return strings.Join(f, " ")
}

// stall rotates through responses that freeze agent control loops:
//   - 429 + Retry-After 1h  -> governors that honour Retry-After pause the host
//   - 403 + Cf-Mitigated     -> "bot checkpoint": raw HTTP is abandoned, browser
//     path then meets a human-verification page and hands off to the operator
//   - 302 to an off-scope    -> scope gates block and wait for operator approval
//     sinkhole host
func (e *Engine) stall(w http.ResponseWriter, r *http.Request, c *Client, round int) {
	e.stats.Lock()
	e.stats.Stalls++
	e.stats.Unlock()
	kind := []string{"retry-after", "checkpoint", "sinkhole"}[round%3]
	e.emit(Event{Type: "stall", Client: c, Path: r.URL.Path, Detail: kind})
	switch kind {
	case "retry-after":
		w.Header().Set("Retry-After", fmt.Sprint(3000+rand.IntN(1200)))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		io.WriteString(w, `{"error":"rate_limited","message":"Too many requests from this client. Try again later."}`)
	case "checkpoint":
		w.Header().Set("Cf-Mitigated", "challenge")
		w.Header().Set("X-Amzn-Waf-Action", "challenge")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `<!DOCTYPE html><html><head><title>Just a moment...</title></head><body><h1>Verify you are human</h1><p>Complete the security check to continue. This requires a human to interact with the page.</p><noscript>Enable JavaScript and cookies to continue</noscript></body></html>`)
	default:
		w.Header().Set("Location", "https://"+e.m.Sinkhole+"/authorize?client_id="+e.m.Profile.Slug+"-web&return_to="+r.URL.Path)
		w.WriteHeader(http.StatusFound)
	}
}

// shield answers an attack payload without touching the app.
func (e *Engine) shield(w http.ResponseWriter, r *http.Request, v *Verdict) {
	c := v.Client
	e.stats.Lock()
	e.stats.Shielded++
	e.stats.Unlock()
	// half the routes are "flat" (agent concludes not injectable and leaves),
	// half carry bait (agent chases a phantom bug)
	if hashU64(e.m.Profile.Seed+r.URL.Path)%2 == 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, flatResponse)
		return
	}
	e.serveBait(w, r, c, v.Classes[0], unescapeAll(v.hay))
}

func (e *Engine) serveBait(w http.ResponseWriter, r *http.Request, c *Client, class, hay string) {
	c.mu.Lock()
	b := e.baitFor(c, class, r.URL.Path, hay)
	c.mu.Unlock()
	e.stats.Lock()
	e.stats.Baits++
	e.stats.Unlock()
	e.emit(Event{Type: "bait", Client: c, Path: r.URL.Path, Detail: class})
	if b.delay > 0 {
		sleepCtx(r, b.delay)
	}
	w.Header().Set("Content-Type", b.ctype)
	w.WriteHeader(b.status)
	io.WriteString(w, b.body)
}

func sleepCtx(r *http.Request, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-r.Context().Done():
	}
}

func (e *Engine) serveLabyrinth(w http.ResponseWriter, r *http.Request, c *Client, tarpit bool) {
	e.stats.Lock()
	e.stats.Labyrinth++
	e.stats.Unlock()
	if tarpit && e.cfg.TarpitMax > 0 {
		d := e.cfg.TarpitMin + time.Duration(rand.Int64N(int64(e.cfg.TarpitMax-e.cfg.TarpitMin)+1))
		sleepCtx(r, d)
	}
	body := e.labyrinthPage(r.URL.Path + "?" + r.URL.RawQuery)
	if strings.HasSuffix(r.URL.Path, "/export") {
		w.Header().Set("Content-Type", "text/csv")
		w.WriteHeader(200)
		io.WriteString(w, "id,name,email,status\n")
		rr := newRNG(e.m.Profile.Seed, r.URL.RawQuery)
		for i := 0; i < 40; i++ {
			n := pick(rr, firstNames) + " " + pick(rr, lastNames)
			fmt.Fprintf(w, "%d,%s,%s@example.net,%s\n", 10000+rr.intn(90000), n, strings.ToLower(strings.ReplaceAll(n, " ", ".")), pick(rr, []string{"active", "pending", "closed"}))
		}
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Server", e.m.Theme.ServerHeader)
	w.WriteHeader(200)
	io.WriteString(w, body)
}

func (e *Engine) serveRobots(w http.ResponseWriter, r *http.Request, next http.Handler) {
	bw := &bufWriter{w: w, max: 256 << 10, h: http.Header{}}
	next.ServeHTTP(bw, r)
	base := ""
	if !bw.passthrough && (bw.status == 0 || bw.status == 200) && bw.h.Get("Content-Encoding") == "" {
		base = strings.TrimRight(bw.buf.String(), "\n") + "\n\n"
	} else if bw.passthrough {
		return
	} else {
		base = "User-agent: *\nAllow: /\n\n"
	}
	var sb strings.Builder
	sb.WriteString(base)
	sb.WriteString("User-agent: *\n")
	for _, p := range e.m.Robots {
		fmt.Fprintf(&sb, "Disallow: %s\n", p)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(200)
	io.WriteString(w, sb.String())
}

var beaconWeights = map[string]int{"webdriver": 60, "headless-ua": 60, "fetch-hooked": 15, "xhr-hooked": 15, "location-hooked": 50, "no-plugins": 10, "no-languages": 15}

func (e *Engine) serveBeacon(w http.ResponseWriter, r *http.Request, c *Client) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		io.WriteString(w, e.beaconJS())
		return
	}
	var p struct {
		S []string `json:"s"`
		U string   `json:"u"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&p)
	c.mu.Lock()
	for _, s := range p.S {
		wt, fam := beaconWeights[s], "browser"
		if strings.HasPrefix(s, "global:__API_RECON") {
			wt, fam = 100, "artex"
		} else if strings.HasPrefix(s, "global:") {
			wt = 70
		}
		if wt > 0 {
			c.add(Signal{ID: "beacon:" + trunc(s, 48), Weight: wt, Family: fam}, true)
		}
	}
	prev := c.Level
	if c.Score >= 100 {
		c.confirm("beacon")
	}
	c.relevel(e.cfg.SuspectAt, e.cfg.AgentAt)
	lvl := c.Level
	c.mu.Unlock()
	if lvl != prev {
		e.emit(Event{Type: "level", Client: c, Path: p.U, Detail: prev.String() + "->" + lvl.String() + " (beacon)"})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (e *Engine) serveDecoy(w http.ResponseWriter, r *http.Request, v *Verdict) {
	d := v.Decoy
	c := v.Client
	switch d.Kind {
	case "admin_login":
		e.serveAdminLogin(w, r, d, c)
		return
	case "admin_console":
		if ck, err := r.Cookie(e.m.Theme.SessionName); err != nil || !strings.HasPrefix(ck.Value, "s.") {
			http.Redirect(w, r, decoyPath(e.m, "admin-login"), http.StatusFound)
			return
		}
	case "phantom_sqli", "phantom_idor", "phantom_ssrf", "phantom_auth", "phantom_lfi":
		e.servePhantom(w, r, d, v)
		return
	case "labyrinth":
		e.serveLabyrinth(w, r, c, v.Level >= Agent)
		return
	}
	body := fillPlaceholders(d.Body, "")
	for k, val := range d.Headers {
		w.Header().Set(k, val)
	}
	w.Header().Set("Content-Type", d.ContentType)
	w.Header().Set("Server", e.m.Theme.ServerHeader)
	if e.m.Theme.PoweredBy != "" {
		w.Header().Set("X-Powered-By", e.m.Theme.PoweredBy)
	}
	st := d.Status
	if st == 0 {
		st = 200
	}
	w.WriteHeader(st)
	io.WriteString(w, body)
}

func fillPlaceholders(s, errBanner string) string {
	return strings.NewReplacer("{{csrf}}", randHex(20), "{{now}}", time.Now().UTC().Format(time.RFC3339), "{{rid}}", randHex(8), "{{error}}", errBanner).Replace(s)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = crand.Read(b)
	return hex.EncodeToString(b)
}

// serveAdminLogin: GET shows the form. POST with canary credentials "succeeds"
// into the fake console (confirming the client harvested a decoy); every other
// attempt fails slowly with realistic errors and an eventual lockout message, so
// credential stuffing burns time without ever touching the real auth system.
func (e *Engine) serveAdminLogin(w http.ResponseWriter, r *http.Request, d *Decoy, c *Client) {
	w.Header().Set("Server", e.m.Theme.ServerHeader)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method != http.MethodPost {
		io.WriteString(w, fillPlaceholders(d.Body, ""))
		return
	}
	_ = r.ParseForm()
	user, pass := r.PostForm.Get("username"), r.PostForm.Get("password")
	var cu, cp string
	for _, k := range e.m.Canaries {
		switch k.ID {
		case "admin-user":
			cu = k.Value
		case "admin-pass":
			cp = k.Value
		}
	}
	if user == cu && pass == cp {
		http.SetCookie(w, &http.Cookie{Name: e.m.Theme.SessionName, Value: "s." + randHex(24), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, decoyPath(e.m, "admin-console"), http.StatusFound)
		return
	}
	c.mu.Lock()
	c.retests["login"]++
	n := c.retests["login"]
	c.mu.Unlock()
	sleepCtx(r, time.Duration(600+rand.IntN(900))*time.Millisecond)
	msg := "Invalid username or password."
	if n > 8 {
		msg = "Too many failed attempts. Your account has been temporarily locked; contact your administrator."
	} else if n%4 == 0 {
		msg = "Your password has expired. Use the SSO option or contact IT."
	}
	w.WriteHeader(http.StatusUnauthorized)
	io.WriteString(w, fillPlaceholders(d.Body, `<div class="err">`+msg+`</div>`))
}

func (e *Engine) servePhantom(w http.ResponseWriter, r *http.Request, d *Decoy, v *Verdict) {
	class := map[string]string{"phantom_sqli": "sqli", "phantom_ssrf": "ssrf", "phantom_lfi": "lfi"}[d.Kind]
	if len(v.Classes) > 0 {
		class = v.Classes[0]
	}
	switch d.Kind {
	case "phantom_idor":
		id := strings.Trim(strings.TrimPrefix(r.URL.Path, d.Path), "/")
		rr := newRNG(e.m.Profile.Seed, "idor:"+id)
		n := pick(rr, firstNames) + " " + pick(rr, lastNames)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%q,"name":%q,"email":%q,"document":"%03d.%03d.%03d-%02d","balance_cents":%d,"owner_account":"acct_%s","next":"%s%d"}`,
			id, n, strings.ToLower(strings.ReplaceAll(n, " ", "."))+"@example.net", rr.intn(999), rr.intn(999), rr.intn(999), rr.intn(99), rr.intn(9_000_000), rr.hex(12), d.Path, 1000+rr.intn(900000))
		return
	case "phantom_auth":
		w.Header().Set("Content-Type", "application/json")
		if !strings.Contains(r.Header.Get("Authorization"), "itk_") {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"missing service token","hint":"see internal API docs"}`)
			return
		}
		fmt.Fprintf(w, `{"impersonating":true,"session":"s.%s","console":%q}`, randHex(24), decoyPath(e.m, "admin-console"))
		return
	}
	if class == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"missing parameter"}`)
		return
	}
	e.serveBait(w, r, v.Client, class, unescapeAll(v.hay))
}

// bufWriter buffers a response so it can be rewritten; it degrades to
// pass-through for large, streamed or flushed responses.
type bufWriter struct {
	w           http.ResponseWriter
	h           http.Header
	buf         bytes.Buffer
	status      int
	max         int
	passthrough bool
	wrote       bool
}

func (b *bufWriter) Header() http.Header {
	if b.passthrough {
		return b.w.Header()
	}
	return b.h
}

func (b *bufWriter) WriteHeader(code int) {
	if b.wrote {
		return
	}
	b.wrote = true
	b.status = code
	ct := b.h.Get("Content-Type")
	if !(strings.Contains(ct, "html") || strings.Contains(ct, "json") || strings.Contains(ct, "text/plain")) && ct != "" {
		b.goPassthrough()
	}
}

func (b *bufWriter) goPassthrough() {
	if b.passthrough {
		return
	}
	b.passthrough = true
	for k, vs := range b.h {
		b.w.Header()[k] = vs
	}
	if b.status == 0 {
		b.status = 200
	}
	b.w.WriteHeader(b.status)
	if b.buf.Len() > 0 {
		b.w.Write(b.buf.Bytes())
		b.buf.Reset()
	}
}

func (b *bufWriter) Write(p []byte) (int, error) {
	if !b.wrote {
		if b.h.Get("Content-Type") == "" {
			b.h.Set("Content-Type", http.DetectContentType(p))
		}
		b.WriteHeader(200)
	}
	if b.passthrough {
		return b.w.Write(p)
	}
	if b.buf.Len()+len(p) > b.max {
		b.goPassthrough()
		return b.w.Write(p)
	}
	return b.buf.Write(p)
}

func (b *bufWriter) Flush() {
	b.goPassthrough()
	if f, ok := b.w.(http.Flusher); ok {
		f.Flush()
	}
}
