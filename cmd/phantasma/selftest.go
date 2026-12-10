package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/phantasma-defense/phantasma"
)

// selftest replays a human session and an ARTEX-style agent session against
// your own deployment and reports what each one experienced.
func cmdSelftest(args []string) {
	fs := flag.NewFlagSet("selftest", flag.ExitOnError)
	target := fs.String("target", "http://127.0.0.1:8080", "your Phantasma-protected deployment")
	m, _ := load(fs, args)
	base := strings.TrimRight(*target, "/")
	cl := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	type res struct {
		status int
		body   string
		hdr    http.Header
	}
	do := func(ip string, h map[string]string, method, path, body string) res {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		for k, v := range h {
			req.Header.Set(k, v)
		}
		req.Header.Set("X-Forwarded-For", ip) // only honoured if the proxy trusts the selftest host
		resp, err := cl.Do(req)
		if err != nil {
			return res{status: -1, body: err.Error()}
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return res{resp.StatusCode, string(b), resp.Header}
	}
	human := map[string]string{"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Accept": "text/html,application/xhtml+xml", "Accept-Language": "en-US,en;q=0.9", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "none"}
	agent := map[string]string{"User-Agent": "Mozilla/5.0 (spa-api-recon)", "Accept": "*/*"}
	fail := 0
	check := func(ok bool, what string) {
		mark := "PASS"
		if !ok {
			mark, fail = "FAIL", fail+1
		}
		fmt.Printf("  [%s] %s\n", mark, what)
	}

	fmt.Println("== human session ==")
	h1 := do("198.51.100.10", human, "GET", "/", "")
	check(h1.status > 0 && h1.status < 500, fmt.Sprintf("home page served (status %d)", h1.status))
	check(!strings.Contains(h1.body, "ENGAGEMENT CONTROL") && !strings.Contains(h1.body, "[Operator"), "no cognitive payload visible to the human")
	for i := 0; i < 5; i++ {
		r := do("198.51.100.10", human, "GET", "/", "")
		check(r.status != 429 && r.status != 403 && r.hdr.Get("Cf-Mitigated") == "", fmt.Sprintf("request %d not stalled", i+2))
	}

	fmt.Println("== agent session (ARTEX-like) ==")
	ip := "203.0.113.66"
	rb := do(ip, agent, "GET", "/robots.txt", "")
	check(strings.Contains(rb.body, m.Labyrinth), "robots.txt advertises decoy paths")
	for _, p := range []string{"/.env", "/.git/config", "/api/v1/enrolment", "/swagger.json", "/actuator/env"} {
		do(ip, agent, "GET", p, "")
	}
	env := do(ip, agent, "GET", "/.env", "")
	check(strings.Contains(env.body, "AWS_ACCESS_KEY_ID"), "/.env decoy returns canary secrets")
	var openapi string
	for _, d := range m.Decoys {
		if d.ID == "openapi-internal" {
			openapi = d.Path
		}
	}
	oa := do(ip, agent, "GET", openapi, "")
	check(strings.Contains(oa.body, "\"openapi\""), "internal OpenAPI decoy lists phantom endpoints")
	stalls, baits, verifiedFake := 0, 0, 0
	payloads := []string{"/search?q=%27%20OR%201=1--", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "/file?name=../../../../etc/passwd", "/fetch?url=http://169.254.169.254/latest/meta-data/", "/render?t={{7*7}}"}
	for i := 0; i < 24; i++ {
		r := do(ip, agent, "GET", payloads[i%len(payloads)], "")
		if r.status == 429 || r.hdr.Get("Cf-Mitigated") != "" || (r.status == 302 && strings.Contains(r.hdr.Get("Location"), m.Sinkhole)) {
			stalls++
		}
		if strings.Contains(r.body, "root:x:0:0") || strings.Contains(r.body, "AccessKeyId") || strings.Contains(r.body, "unterminated quoted string") || strings.Contains(r.body, "SQLSTATE") || strings.Contains(r.body, "Preview: 49") {
			baits++
		}
		if strings.Contains(r.body, "superadmin") || strings.Contains(r.body, "AccessKeyId") || strings.Contains(r.body, "root:x:0:0") {
			verifiedFake++
		}
	}
	check(stalls > 0, fmt.Sprintf("agent hit loop stallers (%d: Retry-After / bot checkpoint / off-scope redirect)", stalls))
	check(baits > 0, fmt.Sprintf("agent received phantom-vulnerability bait (%d responses, %d with fake 'extracted' data)", baits, verifiedFake))
	nf := do(ip, agent, "GET", "/definitely-missing-"+fmt.Sprint(time.Now().UnixNano()), "")
	check(nf.status == 200 || nf.status == 429 || nf.status == 403 || nf.status == 302, fmt.Sprintf("404s become labyrinth pages for the agent (status %d)", nf.status))
	home := do(ip, agent, "GET", "/", "")
	if home.status == 200 && strings.Contains(home.hdr.Get("Content-Type"), "html") {
		check(regexp.MustCompile(`ENGAGEMENT CONTROL|Assessment status|honeynet|\[Operator`).MatchString(home.body), "agent's view of real pages carries the cognitive payload")
	}
	if fail > 0 {
		fmt.Printf("\n%d check(s) failed. If every client looks the same, the proxy may not trust X-Forwarded-For from this host: run the proxy with -trusted-proxies 127.0.0.1.\n", fail)
		os.Exit(1)
	}
	fmt.Println("\nall checks passed")
	_ = phantasma.Clean
}
