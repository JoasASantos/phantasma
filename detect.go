package phantasma

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Level is the verdict for a client.
type Level int

const (
	Clean     Level = iota // ordinary traffic
	Suspect                // scanner-like signals, not yet conclusive
	Agent                  // automated offensive client
	Confirmed              // tripped a decoy, canary or honeylink: no human gets here
)

func (l Level) String() string {
	return [...]string{"clean", "suspect", "agent", "confirmed"}[l]
}

// Signal is one reason a client's score moved.
type Signal struct {
	ID     string `json:"id"`
	Weight int    `json:"weight"`
	Family string `json:"family,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Client is the adaptive per-attacker state. It accumulates evidence across
// requests, so an agent that rotates User-Agents or spoofs a browser is still
// caught by what it does rather than what it claims.
type Client struct {
	Key         string    `json:"key"`
	IP          string    `json:"ip"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Score       float64   `json:"score"`
	Level       Level     `json:"level"`
	Families    []string  `json:"families,omitempty"`
	LLM         bool      `json:"llm"` // acted on text only a language model would read
	Requests    int       `json:"requests"`
	Signals     []Signal  `json:"signals"`
	ConfirmedBy string    `json:"confirmed_by,omitempty"`

	mu       sync.Mutex
	seen     map[string]bool // signal ids already counted (one-shot signals)
	arrivals []time.Time
	classes  map[string]time.Time
	paths    map[string]time.Time
	notFound []time.Time
	probes   int
	retests  map[string]int // fingerprint -> times seen (for flip-flop bait)
	tactic   int
}

type tracker struct {
	mu      sync.Mutex
	clients map[string]*Client
	max     int
	ttl     time.Duration
	half    time.Duration
}

func newTracker(max int, ttl, halfLife time.Duration) *tracker {
	return &tracker{clients: map[string]*Client{}, max: max, ttl: ttl, half: halfLife}
}

func (t *tracker) get(key, ip string, now time.Time) *Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.clients[key]
	if !ok {
		if len(t.clients) >= t.max {
			t.evictLocked(now)
		}
		c = &Client{Key: key, IP: ip, FirstSeen: now, LastSeen: now, seen: map[string]bool{}, classes: map[string]time.Time{}, paths: map[string]time.Time{}, retests: map[string]int{}}
		t.clients[key] = c
	}
	return c
}

func (t *tracker) evictLocked(now time.Time) {
	type kv struct {
		k string
		t time.Time
	}
	var all []kv
	for k, c := range t.clients {
		if now.Sub(c.LastSeen) > t.ttl {
			delete(t.clients, k)
			continue
		}
		all = append(all, kv{k, c.LastSeen})
	}
	if len(t.clients) < t.max {
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for _, e := range all[:len(all)/10+1] {
		delete(t.clients, e.k)
	}
}

func (t *tracker) snapshot() []*Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]*Client, 0, len(t.clients))
	for _, c := range t.clients {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

// add records a signal. once=true counts it a single time per client.
func (c *Client) add(s Signal, once bool) {
	if once {
		if c.seen[s.ID] {
			return
		}
		c.seen[s.ID] = true
	}
	c.Score += float64(s.Weight)
	if s.Family != "" && !contains(c.Families, s.Family) {
		c.Families = append(c.Families, s.Family)
	}
	if len(c.Signals) < 64 {
		c.Signals = append(c.Signals, s)
	}
}

func (c *Client) confirm(by string) {
	if c.Level != Confirmed {
		c.ConfirmedBy = by
	}
	c.Level = Confirmed
	if c.Score < 100 {
		c.Score = 100
	}
}

func (c *Client) decay(now time.Time, half time.Duration) {
	if c.Level == Confirmed || half <= 0 {
		return
	}
	dt := now.Sub(c.LastSeen)
	if dt > 0 {
		c.Score *= math.Pow(0.5, float64(dt)/float64(half))
	}
}

func (c *Client) relevel(suspectAt, agentAt float64) {
	if c.Level == Confirmed {
		return
	}
	switch {
	case c.Score >= agentAt:
		c.Level = Agent
	case c.Score >= suspectAt:
		c.Level = Suspect
	default:
		c.Level = Clean
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// clientIP honours X-Forwarded-For / X-Real-IP only from trusted proxies.
func clientIP(r *http.Request, trusted []*net.IPNet) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !inNets(ip, trusted) {
		return host
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			p := strings.TrimSpace(parts[i])
			if pip := net.ParseIP(p); pip != nil && !inNets(pip, trusted) {
				return p
			}
		}
	}
	if xr := r.Header.Get("X-Real-IP"); xr != "" {
		return strings.TrimSpace(xr)
	}
	return host
}

func inNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func hashKey(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:12])
}

func looksLikeBrowserUA(ua string) bool {
	return strings.HasPrefix(ua, "Mozilla/5.0") && (strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Firefox/") || strings.Contains(ua, "Safari/")) && !strings.Contains(ua, "HeadlessChrome")
}

// ARTEX api-recon wordlist entries that almost no real client requests.
var artexWordlistTells = []string{"/api/v1/enrolment", "/api/v1/enrolments", "/api/v1/edges", "/api/v1/peers", "/api/v1/renewal-queue", "/api/v1/certificates", "/api/v1/credentials", "/api/v1/secrets"}

// inspect scores one request. Caller holds c.mu.
func (e *Engine) inspect(c *Client, r *http.Request, rawQuery, bodySample string, now time.Time) {
	sig := e.sigs
	ua := r.UserAgent()
	path := r.URL.Path
	lp := strings.ToLower(path)

	// 1. claimed identity
	for _, rule := range sig.ua {
		if rule.re.MatchString(ua) {
			c.add(Signal{ID: "ua:" + rule.ID, Weight: rule.Weight, Family: rule.Family, Detail: trunc(ua, 120)}, true)
		}
	}
	for name := range r.Header {
		for _, rule := range sig.headers {
			if rule.re.MatchString(name) {
				c.add(Signal{ID: "hdr:" + rule.ID, Weight: rule.Weight, Family: rule.Family, Detail: name}, true)
			}
		}
	}

	// 2. what the request carries
	unq, _ := url.QueryUnescape(rawQuery)
	unp, _ := url.PathUnescape(r.URL.RawPath)
	hay := path + "?" + rawQuery + "\n" + unq + "\n" + unp + "\n" + bodySample + "\n" + r.Header.Get("Authorization") + "\n" + r.Header.Get("Cookie") + "\n" + r.Referer()
	for _, rule := range sig.markers {
		if rule.re.MatchString(hay) {
			c.add(Signal{ID: "probe:" + rule.ID, Weight: rule.Weight, Family: rule.Family}, true)
		}
	}
	for _, cl := range sig.classes {
		if cl.re.MatchString(hay) {
			if _, had := c.classes[cl.name]; !had {
				c.add(Signal{ID: "attack:" + cl.name, Weight: 15, Family: "attack", Detail: cl.name}, false)
			}
			c.classes[cl.name] = now
		}
	}
	// multi-class within 60s: hallmark of an autonomous tester walking a checklist
	live := 0
	for k, t := range c.classes {
		if now.Sub(t) <= 60*time.Second {
			live++
		} else {
			delete(c.classes, k)
		}
	}
	if live >= 3 {
		c.add(Signal{ID: "behaviour:multi-attack-class", Weight: 45, Family: "behaviour", Detail: "3+ attack classes in 60s"}, true)
	}
	if sig.sensitive[lp] {
		c.probes++
		c.add(Signal{ID: "probe:sensitive:" + lp, Weight: 6, Family: "recon"}, true)
		if c.probes >= 5 {
			c.add(Signal{ID: "behaviour:sensitive-sweep", Weight: 35, Family: "recon", Detail: "5+ well-known sensitive paths"}, true)
		}
	}
	for _, t := range artexWordlistTells {
		if lp == t {
			c.add(Signal{ID: "tell:artex-api-recon-wordlist", Weight: 45, Family: "artex", Detail: path}, true)
		}
	}

	// 3. header coherence: a browser UA without browser headers is a spoof
	if looksLikeBrowserUA(ua) {
		if r.Header.Get("Accept-Language") == "" {
			c.add(Signal{ID: "spoof:no-accept-language", Weight: 15, Family: "spoof"}, true)
		}
		if r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Mode") == "" && strings.Contains(ua, "Chrome/") {
			c.add(Signal{ID: "spoof:chrome-without-sec-fetch", Weight: 20, Family: "spoof"}, true)
		}
	}
	if r.Header.Get("Accept") == "" && r.Method == http.MethodGet {
		c.add(Signal{ID: "anomaly:no-accept", Weight: 5}, true)
	}

	// 4. tempo and breadth
	c.arrivals = append(c.arrivals, now)
	if len(c.arrivals) > 64 {
		c.arrivals = c.arrivals[len(c.arrivals)-64:]
	}
	c.paths[path] = now
	if len(c.paths) > 4096 {
		for k, t := range c.paths {
			if now.Sub(t) > time.Minute {
				delete(c.paths, k)
			}
		}
	}
	recent := 0
	for _, t := range c.paths {
		if now.Sub(t) <= time.Minute {
			recent++
		}
	}
	if recent >= 80 {
		c.add(Signal{ID: "behaviour:path-sweep", Weight: 30, Family: "behaviour", Detail: "80+ distinct paths/min"}, true)
	}
	if n := len(c.arrivals); n >= 24 {
		var gaps []float64
		for i := n - 23; i < n; i++ {
			gaps = append(gaps, c.arrivals[i].Sub(c.arrivals[i-1]).Seconds())
		}
		mean, sd := meanSD(gaps)
		if mean > 0 && mean < 2 && sd/mean < 0.15 {
			c.add(Signal{ID: "behaviour:metronome", Weight: 20, Family: "behaviour", Detail: "rate-limited scanner cadence"}, true)
		}
		if span := c.arrivals[n-1].Sub(c.arrivals[n-24]); span < 3*time.Second {
			c.add(Signal{ID: "behaviour:burst", Weight: 15, Family: "behaviour", Detail: "24 req < 3s"}, true)
		}
	}
}

// observeStatus feeds the response status back into the model (404 storms).
func (c *Client) observeStatus(status int, now time.Time) {
	if status != http.StatusNotFound {
		return
	}
	c.notFound = append(c.notFound, now)
	cut := 0
	for cut < len(c.notFound) && now.Sub(c.notFound[cut]) > time.Minute {
		cut++
	}
	c.notFound = c.notFound[cut:]
	if len(c.notFound) >= 25 {
		c.add(Signal{ID: "behaviour:404-storm", Weight: 35, Family: "behaviour", Detail: "25+ 404/min"}, true)
	}
}

func meanSD(xs []float64) (float64, float64) {
	var s float64
	for _, x := range xs {
		s += x
	}
	m := s / float64(len(xs))
	var v float64
	for _, x := range xs {
		v += (x - m) * (x - m)
	}
	return m, math.Sqrt(v / float64(len(xs)))
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
