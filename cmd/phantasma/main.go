// Command phantasma: generate deception manifests, run the reverse-proxy
// sidecar or decision API, export WAF rules and self-test a deployment.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/phantasma-defense/phantasma"
)

const usage = `phantasma — deception layer that breaks autonomous AI pentest agents

  phantasma init     -name "Acme Pay" -domain acmepay.com -stack express -sector fintech [-avoid /admin,/api/v1] [-o phantasma.manifest.json]
  phantasma show     [-m phantasma.manifest.json]
  phantasma proxy    -upstream http://127.0.0.1:3000 [-listen :8080] [-m ...] [-mode deceive|monitor|shadow] [-events events.jsonl] [-webhook URL] [-status-token T] [-trusted-proxies CIDR,..]
  phantasma sidecar  [-listen 127.0.0.1:7070] [-m ...] [-token T]        # decision API for any language
  phantasma export   -format nginx|modsecurity|cloudflare|aws-waf|suricata|iocs [-action log|block] [-m ...]
  phantasma selftest -target http://127.0.0.1:8080 [-m ...]              # simulate a human and an agent against YOUR deployment
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "init":
		cmdInit(args)
	case "show":
		cmdShow(args)
	case "proxy":
		cmdProxy(args)
	case "sidecar":
		cmdSidecar(args)
	case "export":
		cmdExport(args)
	case "selftest":
		cmdSelftest(args)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func cmdInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	name := fs.String("name", "", "application name as users see it")
	domain := fs.String("domain", "", "primary domain")
	stack := fs.String("stack", "generic", "express|nextjs|django|flask|fastapi|laravel|rails|spring|aspnet|go|generic")
	sector := fs.String("sector", "generic", "fintech|health|ecommerce|saas|identity|logistics|generic")
	nouns := fs.String("nouns", "", "extra domain nouns, comma separated")
	avoid := fs.String("avoid", "", "real route prefixes decoys must never shadow, comma separated")
	sink := fs.String("sinkhole", "", "off-scope redirect host (default: <slug>-verify.invalid)")
	out := fs.String("o", "phantasma.manifest.json", "output file")
	fs.Parse(args)
	if *name == "" {
		log.Fatal("-name is required")
	}
	seed := make([]byte, 32)
	rand.Read(seed)
	m, err := phantasma.Generate(phantasma.Profile{AppName: *name, Domain: *domain, Stack: *stack, Sector: *sector, Nouns: split(*nouns), Avoid: split(*avoid), Seed: hex.EncodeToString(seed), SinkholeHost: *sink})
	if err != nil {
		log.Fatal(err)
	}
	if err := m.Save(*out); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("wrote %s (%d decoys, %d canaries). Keep it secret: it holds the seed.\n\n", *out, len(m.Decoys), len(m.Canaries))
	show(m)
}

func load(fs *flag.FlagSet, args []string) (*phantasma.Manifest, *flag.FlagSet) {
	path := fs.String("m", "phantasma.manifest.json", "manifest")
	fs.Parse(args)
	m, err := phantasma.LoadManifest(*path)
	if err != nil {
		log.Fatal(err)
	}
	return m, fs
}

func cmdShow(args []string) {
	m, _ := load(flag.NewFlagSet("show", flag.ExitOnError), args)
	show(m)
}

func show(m *phantasma.Manifest) {
	fmt.Printf("%s (%s, %s) — %s\n\nDecoys:\n", m.Profile.AppName, m.Profile.Stack, m.Profile.Domain, m.Theme.AdminTitle)
	for _, d := range m.Decoys {
		fmt.Printf("  %-44s %-14s trip=%-3d lure=%s\n", d.Path, d.Kind, d.Trip, d.Lure)
	}
	fmt.Println("\nPhantom API (documented only in decoy OpenAPI/breadcrumbs):")
	for _, p := range m.Phantom {
		fmt.Printf("  %-5s %-44s bait=%s\n", p.Method, p.Path, p.Bait)
	}
	fmt.Printf("\nLabyrinth: %s/   Beacon: %s   Sinkhole: %s\n", m.Labyrinth, m.BeaconPath, m.Sinkhole)
}

type engineFlags struct {
	mode, events, webhook, statusToken, trusted, allow string
}

func (f *engineFlags) bind(fs *flag.FlagSet) {
	fs.StringVar(&f.mode, "mode", "deceive", "monitor|deceive|shadow")
	fs.StringVar(&f.events, "events", "", "append events as JSONL to this file ('-' = stdout)")
	fs.StringVar(&f.webhook, "webhook", "", "POST trip/canary/level events here")
	fs.StringVar(&f.statusToken, "status-token", "", "enable /__phantasma/status with this bearer token")
	fs.StringVar(&f.trusted, "trusted-proxies", "", "CIDRs whose X-Forwarded-For is trusted")
	fs.StringVar(&f.allow, "allow", "", "CIDRs never touched (your scanners, monitors)")
}

func (f *engineFlags) engine(m *phantasma.Manifest) *phantasma.Engine {
	var sinks []phantasma.EventSink
	if f.events == "-" {
		sinks = append(sinks, phantasma.JSONLSink(os.Stdout))
	} else if f.events != "" {
		fh, err := os.OpenFile(f.events, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		sinks = append(sinks, phantasma.JSONLSink(fh))
	}
	if f.webhook != "" {
		sinks = append(sinks, phantasma.WebhookSink(f.webhook, "trip", "canary", "level"))
	}
	e, err := phantasma.New(m, phantasma.Config{Mode: phantasma.Mode(f.mode), TrustedProxies: split(f.trusted), AllowCIDRs: split(f.allow), Events: phantasma.MultiSink(sinks...)})
	if err != nil {
		log.Fatal(err)
	}
	return e
}

func cmdProxy(args []string) {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	listen := fs.String("listen", ":8080", "listen address")
	upstream := fs.String("upstream", "", "the real application, e.g. http://127.0.0.1:3000")
	var ef engineFlags
	ef.bind(fs)
	m, _ := load(fs, args)
	if *upstream == "" {
		log.Fatal("-upstream is required")
	}
	u, err := url.Parse(*upstream)
	if err != nil {
		log.Fatal(err)
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	orig := rp.Director
	rp.Director = func(r *http.Request) {
		orig(r)
		// the engine rewrites bodies; ask upstream for identity encoding
		r.Header.Del("Accept-Encoding")
	}
	e := ef.engine(m)
	mux := http.NewServeMux()
	if ef.statusToken != "" {
		mux.Handle("/__phantasma/status", e.StatusHandler(ef.statusToken))
	}
	mux.Handle("/", e.Middleware(rp))
	log.Printf("phantasma proxy %s -> %s (mode=%s, %d decoys)", *listen, u, ef.mode, len(m.Decoys))
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func cmdSidecar(args []string) {
	fs := flag.NewFlagSet("sidecar", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:7070", "listen address (keep it private)")
	token := fs.String("token", os.Getenv("PHANTASMA_TOKEN"), "bearer token SDKs must send")
	var ef engineFlags
	ef.bind(fs)
	m, _ := load(fs, args)
	e := ef.engine(m)
	log.Printf("phantasma decision API on %s (mode=%s)", *listen, ef.mode)
	srv := &http.Server{Addr: *listen, Handler: e.DecisionAPI(*token), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func cmdExport(args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	format := fs.String("format", "iocs", "nginx|modsecurity|cloudflare|aws-waf|suricata|iocs")
	action := fs.String("action", "log", "log|block")
	m, _ := load(fs, args)
	out, err := phantasma.ExportWAF(m, *format, *action)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(out)
}
