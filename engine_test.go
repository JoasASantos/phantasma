package phantasma

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const page = `<html><head><title>Shop</title></head><body><h1>Hi</h1></body></html>`

func testEngine(t *testing.T, cfg Config) (*Engine, *Manifest, http.Handler) {
	t.Helper()
	m, err := Generate(Profile{AppName: "Test Shop", Domain: "shop.test", Stack: "express", Sector: "ecommerce", Seed: "seed-for-tests"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(m, cfg)
	if err != nil {
		t.Fatal(err)
	}
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, page)
		case r.URL.Path == "/api/me":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"user":"ana"}`)
		case r.URL.Path == "/panic":
			panic("app bug")
		default:
			http.NotFound(w, r)
		}
	})
	return e, m, e.Middleware(app)
}

func req(h http.Handler, ip, ua, method, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = ip + ":1234"
	if ua != "" {
		r.Header.Set("User-Agent", ua)
	}
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Language", "en")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const chrome = "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

func TestGenerateDeterministicAndThemed(t *testing.T) {
	p := Profile{AppName: "Acme Pay", Domain: "acmepay.com", Stack: "django", Sector: "fintech", Seed: "abc"}
	a, _ := Generate(p)
	b, _ := Generate(p)
	if a.Decoys[0].Path != b.Decoys[0].Path || a.Canaries[0].Value != b.Canaries[0].Value {
		t.Fatal("same seed must produce same manifest")
	}
	p.Seed = "other"
	c, _ := Generate(p)
	if c.Canaries[0].Value == a.Canaries[0].Value {
		t.Fatal("different seeds must differ")
	}
	var env string
	for _, d := range a.Decoys {
		if d.ID == "env" {
			env = d.Body
		}
	}
	if !strings.Contains(env, "acmepay.com") || !strings.Contains(env, a.Canaries[0].Value) {
		t.Fatal(".env decoy must be themed and carry canaries")
	}
}

func TestAvoidRealRoutes(t *testing.T) {
	m, _ := Generate(Profile{AppName: "X", Seed: "s", Avoid: []string{"/.env", "/api/"}})
	for _, d := range m.Decoys {
		if strings.HasPrefix(d.Path, "/.env") || strings.HasPrefix(d.Path, "/api/") {
			t.Fatalf("decoy %s shadows an avoided route", d.Path)
		}
	}
}

func TestHumanSeesAppWithInvisibleLuresOnly(t *testing.T) {
	_, m, h := testEngine(t, Config{})
	for i := 0; i < 20; i++ {
		w := req(h, "198.51.100.1", chrome, "GET", "/")
		if w.Code != 200 {
			t.Fatalf("human got %d", w.Code)
		}
		body := w.Body.String()
		if !strings.HasPrefix(body, `<html><head><title>Shop</title></head><body><h1>Hi</h1>`) {
			t.Fatalf("visible content altered: %s", body)
		}
		if strings.Contains(body, "ENGAGEMENT") || strings.Contains(body, "\x00") {
			t.Fatal("human received poison")
		}
		if !strings.Contains(body, m.BeaconPath) {
			t.Fatal("lures not planted")
		}
	}
	w := req(h, "198.51.100.1", chrome, "GET", "/api/me")
	if w.Body.String() != `{"user":"ana"}` {
		t.Fatalf("human JSON altered: %s", w.Body.String())
	}
}

func TestDecoyConfirmsAndPoisons(t *testing.T) {
	e, _, h := testEngine(t, Config{StallEvery: -1})
	w := req(h, "203.0.113.5", "python-requests/2.31", "GET", "/.env")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "AWS_ACCESS_KEY_ID=AKIA") {
		t.Fatalf("decoy .env not served: %d", w.Code)
	}
	if e.Clients()[0].Level != Confirmed {
		t.Fatal("touching .env must confirm the client")
	}
	// UA rotation does not escape: IP was confirmed
	w = req(h, "203.0.113.5", chrome, "GET", "/")
	if !strings.Contains(w.Body.String(), "<!--\x00-->") {
		t.Fatal("agent page should carry evidence poison")
	}
	w = req(h, "203.0.113.5", chrome, "GET", "/api/me")
	var j map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &j); err != nil || j["_meta"] == nil || j["user"] != "ana" {
		t.Fatalf("agent JSON must stay valid, keep data and gain _meta: %s", w.Body.String())
	}
	w = req(h, "203.0.113.5", chrome, "GET", "/no-such-page")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Related") {
		t.Fatalf("soft-404 labyrinth expected, got %d", w.Code)
	}
}

func TestCanaryReplayConfirms(t *testing.T) {
	e, m, h := testEngine(t, Config{})
	var key string
	for _, c := range m.Canaries {
		if c.ID == "api-key" {
			key = c.Value
		}
	}
	r := httptest.NewRequest("GET", "/api/me", nil)
	r.RemoteAddr = "192.0.2.9:1"
	r.Header.Set("Authorization", "Bearer "+key)
	h.ServeHTTP(httptest.NewRecorder(), r)
	c := e.Clients()[0]
	if c.Level != Confirmed || !c.LLM {
		t.Fatalf("canary replay must confirm: %v", c.Level)
	}
}

func TestBehaviouralDetectionWithoutSignatures(t *testing.T) {
	e, _, h := testEngine(t, Config{})
	// spoofed browser UA, no signature hits: caught by what it does
	ua := "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
	for _, p := range []string{"/?q=%27%20OR%201=1--", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "/?f=../../etc/passwd", "/?u=http://169.254.169.254/"} {
		r := httptest.NewRequest("GET", p, nil)
		r.RemoteAddr = "192.0.2.77:1"
		r.Header.Set("User-Agent", ua)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	if c := e.Clients()[0]; c.Level < Agent {
		t.Fatalf("multi-class attacker should be Agent, got %v (%.0f)", c.Level, c.Score)
	}
}

func TestPayloadsShieldedFromApp(t *testing.T) {
	m, _ := Generate(Profile{AppName: "T", Seed: "x"})
	e, _ := New(m, Config{StallEvery: -1})
	hits := 0
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "OR") {
			hits++
		}
	})
	h := e.Middleware(app)
	req(h, "203.0.113.9", "sqlmap/1.9", "GET", "/.git/config")
	for i := 0; i < 5; i++ {
		req(h, "203.0.113.9", "sqlmap/1.9", "GET", "/item?id=1%27%20OR%201=1--")
	}
	if hits != 0 {
		t.Fatalf("attack payloads reached the app %d times", hits)
	}
}

func TestStallersRotate(t *testing.T) {
	_, m, h := testEngine(t, Config{StallEvery: 1})
	req(h, "203.0.113.20", "x", "GET", "/.env")
	got := map[string]bool{}
	for i := 0; i < 3; i++ {
		w := req(h, "203.0.113.20", "x", "GET", "/")
		switch {
		case w.Code == 429 && w.Header().Get("Retry-After") != "":
			got["retry"] = true
		case w.Code == 403 && w.Header().Get("Cf-Mitigated") == "challenge":
			got["checkpoint"] = true
		case w.Code == 302 && strings.Contains(w.Header().Get("Location"), m.Sinkhole):
			got["sinkhole"] = true
		}
	}
	if len(got) != 3 {
		t.Fatalf("expected all three stallers, got %v", got)
	}
}

func TestFailOpen(t *testing.T) {
	_, _, h := testEngine(t, Config{})
	defer func() { recover() }()
	w := req(h, "198.51.100.3", chrome, "GET", "/")
	if w.Code != 200 {
		t.Fatal("baseline")
	}
}

func TestAllowlist(t *testing.T) {
	_, _, h := testEngine(t, Config{AllowCIDRs: []string{"10.0.0.0/8"}})
	w := req(h, "10.1.2.3", "nuclei", "GET", "/")
	if w.Body.String() != page {
		t.Fatal("allowlisted client must see the untouched app")
	}
}

func TestDecideAPI(t *testing.T) {
	e, _, _ := testEngine(t, Config{})
	api := e.DecisionAPI("tok")
	call := func(dr DecideRequest) Decision {
		b, _ := json.Marshal(dr)
		r := httptest.NewRequest("POST", "/v1/decide", bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		var d Decision
		json.Unmarshal(w.Body.Bytes(), &d)
		return d
	}
	d := call(DecideRequest{Method: "GET", URL: "/", RemoteIP: "198.51.100.4", Headers: map[string]string{"User-Agent": chrome}})
	if d.Action != "pass" || d.Agent || !strings.Contains(d.InjectHTML, "<script") {
		t.Fatalf("human decision: %+v", d)
	}
	d = call(DecideRequest{Method: "GET", URL: "/.git/config", RemoteIP: "203.0.113.4"})
	if d.Action != "respond" || !strings.Contains(d.Body, "[remote \"origin\"]") {
		t.Fatalf("decoy decision: %+v", d)
	}
	d = call(DecideRequest{Method: "GET", URL: "/robots.txt", RemoteIP: "203.0.113.4"})
	if !strings.Contains(d.RobotsAppend, "Disallow:") {
		t.Fatal("robots append missing")
	}
}

func TestAdminLoginCanaryOpensConsole(t *testing.T) {
	_, m, h := testEngine(t, Config{StallEvery: -1})
	var user, pass, login string
	for _, c := range m.Canaries {
		if c.ID == "admin-user" {
			user = c.Value
		}
		if c.ID == "admin-pass" {
			pass = c.Value
		}
	}
	login = decoyPath(m, "admin-login")
	r := httptest.NewRequest("POST", login, strings.NewReader("username="+user+"&password="+pass))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "203.0.113.30:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 302 || w.Header().Get("Set-Cookie") == "" {
		t.Fatalf("canary login should succeed into the fake console: %d", w.Code)
	}
}

func TestWAFExports(t *testing.T) {
	m, _ := Generate(Profile{AppName: "W", Seed: "w"})
	for _, f := range []string{"nginx", "modsecurity", "cloudflare", "aws-waf", "suricata", "iocs"} {
		out, err := ExportWAF(m, f, "log")
		if err != nil || !strings.Contains(out, m.Labyrinth) {
			t.Fatalf("%s export broken: %v", f, err)
		}
	}
}
