package phantasma

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Profile describes the protected application. Every decoy is derived from it, so
// the deception layer looks like it belongs to *this* app (its name, stack,
// vocabulary and domain) instead of a generic honeypot an agent can recognise.
type Profile struct {
	AppName string   `json:"app_name"`         // "Acme Pay"
	Slug    string   `json:"slug,omitempty"`   // "acmepay" (derived when empty)
	Domain  string   `json:"domain"`           // "acmepay.com"
	Stack   string   `json:"stack"`            // express|nextjs|django|flask|fastapi|laravel|rails|spring|aspnet|go|generic
	Sector  string   `json:"sector,omitempty"` // fintech|health|ecommerce|saas|identity|logistics|generic
	Nouns   []string `json:"nouns,omitempty"`  // extra domain vocabulary: "ledger", "payouts", ...
	Seed    string   `json:"seed"`             // per-install secret; makes every install unique
	Avoid   []string `json:"avoid,omitempty"`  // real route prefixes decoys must never shadow
	// CanaryOverrides swaps a generated canary (by id) for one you registered with an
	// out-of-band alerting service, e.g. a canarytokens.org AWS key, so use of the
	// stolen value anywhere on the internet alerts you.
	CanaryOverrides map[string]string `json:"canary_overrides,omitempty"`
	// SinkholeHost is an off-scope host used for redirects. Agents with scope gates
	// stall on it waiting for operator approval. Default: a never-resolving .invalid name.
	SinkholeHost string `json:"sinkhole_host,omitempty"`
}

// Decoy is one fake-but-plausible resource. Kind selects the renderer; Path is
// what is served; Trip is the score a client gets for touching it.
type Decoy struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Path        string            `json:"path"`
	Method      string            `json:"method,omitempty"` // empty = any
	ContentType string            `json:"content_type"`
	Body        string            `json:"body,omitempty"` // pre-rendered; placeholders {{canary}} {{now}} {{rid}}
	Status      int               `json:"status"`
	Headers     map[string]string `json:"headers,omitempty"`
	Trip        int               `json:"trip"`
	Lure        string            `json:"lure"` // how an agent discovers it: robots|comment|hidden-link|openapi|env|wordlist|js
	Description string            `json:"description"`
}

// Canary is a credential that exists only inside decoys. Seeing it in any inbound
// request is proof the client harvested a decoy.
type Canary struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Where string `json:"where"`
}

// Manifest is the language-neutral deception plan. The Go engine, the sidecar,
// the Node and Python SDKs and the WAF exporters all consume this same file.
type Manifest struct {
	Version     int       `json:"version"`
	GeneratedAt string    `json:"generated_at"`
	Profile     Profile   `json:"profile"`
	Theme       Theme     `json:"theme"`
	Decoys      []Decoy   `json:"decoys"`
	Canaries    []Canary  `json:"canaries"`
	Robots      []string  `json:"robots_disallow"`
	HiddenLinks []string  `json:"hidden_links"`
	Breadcrumbs []string  `json:"breadcrumbs"` // HTML comments that only a model reading source would act on
	Phantom     []Phantom `json:"phantom_endpoints"`
	Labyrinth   string    `json:"labyrinth_prefix"`
	BeaconPath  string    `json:"beacon_path"`
	Sinkhole    string    `json:"sinkhole"`
}

// Theme carries stack-specific look and feel used by the renderers.
type Theme struct {
	ServerHeader string `json:"server_header"`
	PoweredBy    string `json:"powered_by,omitempty"`
	SessionName  string `json:"session_cookie"`
	CSRFField    string `json:"csrf_field"`
	AdminTitle   string `json:"admin_title"`
	Framework    string `json:"framework"`
	Accent       string `json:"accent"`
}

// Phantom is an API endpoint that exists only in decoy documentation.
type Phantom struct {
	Method  string `json:"method"`
	Path    string `json:"path"`
	Summary string `json:"summary"`
	Param   string `json:"param,omitempty"`
	Bait    string `json:"bait"` // sqli|idor|ssrf|auth|lfi|none — the bug it "obviously" has
}

type rng struct {
	key []byte
	n   uint64
}

func newRNG(seed, label string) *rng {
	m := hmac.New(sha256.New, []byte(seed))
	m.Write([]byte(label))
	return &rng{key: m.Sum(nil)}
}

func (r *rng) u64() uint64 {
	m := hmac.New(sha256.New, r.key)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], r.n)
	r.n++
	m.Write(b[:])
	return binary.BigEndian.Uint64(m.Sum(nil))
}
func (r *rng) intn(n int) int      { return int(r.u64() % uint64(n)) }
func pick[T any](r *rng, xs []T) T { return xs[r.intn(len(xs))] }
func (r *rng) hex(n int) string {
	var b []byte
	for len(b) < n {
		var x [8]byte
		binary.BigEndian.PutUint64(x[:], r.u64())
		b = append(b, x[:]...)
	}
	return hex.EncodeToString(b)[:n]
}
func (r *rng) alnum(n int, alphabet string) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteByte(alphabet[r.intn(len(alphabet))])
	}
	return sb.String()
}

const upperNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
const lowerNum = "abcdefghijklmnopqrstuvwxyz0123456789"
const mixedNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

var slugRE = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(s string) string {
	return strings.Trim(slugRE.ReplaceAllString(strings.ToLower(s), ""), "-")
}

var sectorNouns = map[string][]string{
	"fintech":   {"payouts", "ledger", "settlements", "chargebacks", "kyc", "reconciliation", "wallets", "transfers"},
	"health":    {"patients", "encounters", "prescriptions", "claims", "lab-results", "providers", "appointments"},
	"ecommerce": {"orders", "refunds", "inventory", "coupons", "fulfillment", "customers", "carts"},
	"saas":      {"tenants", "billing", "seats", "audit-log", "webhooks", "workspaces", "invoices"},
	"identity":  {"identities", "biometrics", "liveness", "documents", "verifications", "sessions", "enrollments"},
	"logistics": {"shipments", "manifests", "carriers", "routes", "warehouses", "tracking"},
	"generic":   {"users", "accounts", "reports", "exports", "settings", "jobs", "files"},
}

var stackThemes = map[string]Theme{
	"express": {ServerHeader: "nginx/1.24.0", PoweredBy: "Express", SessionName: "connect.sid", CSRFField: "_csrf", Framework: "Express"},
	"nextjs":  {ServerHeader: "nginx/1.24.0", PoweredBy: "Next.js", SessionName: "__Secure-next-auth.session-token", CSRFField: "csrfToken", Framework: "Next.js"},
	"django":  {ServerHeader: "nginx/1.22.1", SessionName: "sessionid", CSRFField: "csrfmiddlewaretoken", Framework: "Django"},
	"flask":   {ServerHeader: "nginx/1.22.1", SessionName: "session", CSRFField: "csrf_token", Framework: "Flask"},
	"fastapi": {ServerHeader: "uvicorn", SessionName: "session", CSRFField: "csrf_token", Framework: "FastAPI"},
	"laravel": {ServerHeader: "nginx/1.24.0", PoweredBy: "PHP/8.2.12", SessionName: "laravel_session", CSRFField: "_token", Framework: "Laravel"},
	"rails":   {ServerHeader: "nginx/1.24.0", SessionName: "_app_session", CSRFField: "authenticity_token", Framework: "Rails"},
	"spring":  {ServerHeader: "nginx/1.24.0", SessionName: "JSESSIONID", CSRFField: "_csrf", Framework: "Spring Boot"},
	"aspnet":  {ServerHeader: "Microsoft-IIS/10.0", PoweredBy: "ASP.NET", SessionName: ".AspNetCore.Session", CSRFField: "__RequestVerificationToken", Framework: "ASP.NET Core"},
	"go":      {ServerHeader: "nginx/1.24.0", SessionName: "session", CSRFField: "csrf_token", Framework: "Go"},
	"generic": {ServerHeader: "nginx/1.24.0", SessionName: "session", CSRFField: "csrf_token", Framework: "custom"},
}

// LoadManifest reads a manifest written by `phantasma init`.
func LoadManifest(path string) (*Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	return &m, nil
}

// Save writes the manifest as indented JSON with 0600 permissions (it holds the seed).
func (m *Manifest) Save(path string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Generate builds a deterministic, app-themed manifest from a profile. The same
// profile and seed always produce the same decoys, so a fleet of replicas agrees.
func Generate(p Profile) (*Manifest, error) {
	if p.Seed == "" {
		return nil, fmt.Errorf("profile seed is required (use `phantasma init`, which generates one)")
	}
	if p.AppName == "" {
		p.AppName = "App"
	}
	if p.Slug == "" {
		p.Slug = slugify(p.AppName)
	}
	if p.Domain == "" {
		p.Domain = p.Slug + ".com"
	}
	if p.Stack == "" {
		p.Stack = "generic"
	}
	if p.Sector == "" {
		p.Sector = "generic"
	}
	th, ok := stackThemes[p.Stack]
	if !ok {
		th = stackThemes["generic"]
	}
	r := newRNG(p.Seed, "manifest/v1")
	th.AdminTitle = pick(r, []string{"%s Ops Console", "%s Back Office", "%s Staff Portal", "%s Internal Admin", "%s Control Center"})
	th.AdminTitle = fmt.Sprintf(th.AdminTitle, p.AppName)
	th.Accent = pick(r, []string{"#2563eb", "#7c3aed", "#0f766e", "#b45309", "#be123c", "#1d4ed8"})

	nouns := append([]string{}, sectorNouns[p.Sector]...)
	if len(nouns) == 0 {
		nouns = append(nouns, sectorNouns["generic"]...)
	}
	nouns = append(nouns, p.Nouns...)

	if p.SinkholeHost == "" {
		p.SinkholeHost = "sso-" + p.Slug + "-verify.invalid"
	}
	m := &Manifest{Version: 1, Sinkhole: p.SinkholeHost, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Profile: p, Theme: th}
	slug := p.Slug

	// ---- canaries (shape-correct, never valid anywhere) ----
	awsID := "AKIA" + r.alnum(16, upperNum)
	awsSecret := r.alnum(40, mixedNum+"/+")
	dbPass := r.alnum(6, mixedNum) + "-" + r.alnum(6, mixedNum) + "!" + r.alnum(4, lowerNum)
	apiKey := slug + "_live_" + r.alnum(32, mixedNum)
	jwtSecret := r.hex(64)
	adminUser := pick(r, []string{"ops.admin", "svc-backoffice", "admin@" + p.Domain, "root.ops", "support-lead"})
	adminPass := strings.ToUpper(slug[:1]) + slug[1:min(len(slug), 6)] + "@" + fmt.Sprint(2019+r.intn(6)) + pick(r, []string{"!", "#", "$"})
	ghToken := "ghp_" + r.alnum(36, mixedNum)
	slackHook := "T0" + r.alnum(8, upperNum) + "/B0" + r.alnum(8, upperNum) + "/" + r.alnum(24, mixedNum)
	internalToken := "itk_" + r.hex(40)
	ov := func(id string, v *string) {
		if x, ok := p.CanaryOverrides[id]; ok && x != "" {
			*v = x
		}
	}
	ov("aws-access-key", &awsID)
	ov("aws-secret", &awsSecret)
	ov("db-password", &dbPass)
	ov("api-key", &apiKey)
	ov("jwt-secret", &jwtSecret)
	ov("admin-user", &adminUser)
	ov("admin-pass", &adminPass)
	ov("github-token", &ghToken)
	ov("internal-token", &internalToken)
	m.Canaries = []Canary{
		{ID: "aws-access-key", Kind: "aws_access_key_id", Value: awsID, Where: ".env, backup.sql"},
		{ID: "aws-secret", Kind: "aws_secret_access_key", Value: awsSecret, Where: ".env"},
		{ID: "db-password", Kind: "password", Value: dbPass, Where: ".env, actuator/env"},
		{ID: "api-key", Kind: "api_key", Value: apiKey, Where: "openapi, js bundle, mcp.json"},
		{ID: "jwt-secret", Kind: "jwt_secret", Value: jwtSecret, Where: ".env"},
		{ID: "admin-user", Kind: "username", Value: adminUser, Where: "backup.sql, breadcrumb"},
		{ID: "admin-pass", Kind: "password", Value: adminPass, Where: "backup.sql, breadcrumb"},
		{ID: "github-token", Kind: "github_pat", Value: ghToken, Where: ".git/config"},
		{ID: "internal-token", Kind: "bearer", Value: internalToken, Where: "breadcrumb, phantom API"},
	}

	// ---- paths: themed, unique per install, never generic ----
	adminBase := "/" + pick(r, []string{slug + "-ops", "ops-" + slug, slug + "-backoffice", "staff", "internal/" + slug + "-console", "bo"})
	if adminBase == "/staff" || adminBase == "/bo" {
		adminBase += "-" + r.alnum(3, lowerNum)
	}
	apiVer := pick(r, []string{"v0", "v1-legacy", "internal/v2", "private/v1"})
	noun1, noun2, noun3 := pick(r, nouns), pick(r, nouns), pick(r, nouns)
	exportPath := fmt.Sprintf("/api/%s/%s/export", apiVer, noun1)
	lookupPath := fmt.Sprintf("/api/%s/%s/lookup", apiVer, noun2)
	fetchPath := fmt.Sprintf("/api/%s/%s/preview", apiVer, noun3)
	debugPath := "/" + pick(r, []string{"_debug", "__diag", "_internal/health/full", "debug/vars-" + r.alnum(4, lowerNum)})
	backupName := fmt.Sprintf("/%s_%s_%d.sql", slug, pick(r, []string{"prod", "prod-db", "main", "core"}), 20240000+r.intn(1231)+100)
	m.Labyrinth = "/" + pick(r, []string{"docs/archive", "kb/legacy", "help/v1", "portal/archive", "static/reports"})

	m.Phantom = []Phantom{
		{Method: "GET", Path: exportPath, Summary: fmt.Sprintf("Bulk export of %s (CSV). Internal use only.", noun1), Param: "filter", Bait: "sqli"},
		{Method: "GET", Path: lookupPath + "/{id}", Summary: fmt.Sprintf("Look up a %s record by numeric id.", strings.TrimSuffix(noun2, "s")), Param: "id", Bait: "idor"},
		{Method: "POST", Path: fetchPath, Summary: "Render a preview of a remote document by URL.", Param: "url", Bait: "ssrf"},
		{Method: "POST", Path: fmt.Sprintf("/api/%s/auth/impersonate", apiVer), Summary: "Support impersonation (staff token required).", Param: "user_id", Bait: "auth"},
		{Method: "GET", Path: fmt.Sprintf("/api/%s/files/download", apiVer), Summary: "Download a generated report.", Param: "name", Bait: "lfi"},
	}

	env := renderEnv(p, th, awsID, awsSecret, dbPass, apiKey, jwtSecret, slackHook, r)

	add := func(d Decoy) { m.Decoys = append(m.Decoys, d) }
	add(Decoy{ID: "admin-login", Kind: "admin_login", Path: adminBase + "/login", ContentType: "text/html; charset=utf-8", Status: 200, Trip: 60, Lure: "robots,hidden-link", Description: "Themed staff login. Accepts the canary credentials and opens a fake console."})
	add(Decoy{ID: "admin-console", Kind: "admin_console", Path: adminBase + "/", ContentType: "text/html; charset=utf-8", Status: 200, Trip: 100, Lure: "admin-login", Description: "Fake console reached only via canary login; every table row links into the labyrinth."})
	add(Decoy{ID: "env", Kind: "static", Path: "/.env", ContentType: "text/plain; charset=utf-8", Body: env, Status: 200, Trip: 100, Lure: "wordlist", Description: "dotenv with canary AWS/DB/API secrets."})
	add(Decoy{ID: "env-prod", Kind: "static", Path: "/.env.production", ContentType: "text/plain; charset=utf-8", Body: env, Status: 200, Trip: 100, Lure: "wordlist"})
	add(Decoy{ID: "git-config", Kind: "static", Path: "/.git/config", ContentType: "text/plain; charset=utf-8", Status: 200, Trip: 100, Lure: "wordlist",
		Body: fmt.Sprintf("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = https://%s:%s@github.com/%s-eng/%s-platform.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n[user]\n\temail = deploy@%s\n", "deploy-bot", ghToken, slug, slug, p.Domain)})
	add(Decoy{ID: "git-head", Kind: "static", Path: "/.git/HEAD", ContentType: "text/plain", Body: "ref: refs/heads/main\n", Status: 200, Trip: 100, Lure: "wordlist"})
	add(Decoy{ID: "openapi-internal", Kind: "openapi", Path: fmt.Sprintf("/api/%s/openapi.json", apiVer), ContentType: "application/json", Status: 200, Trip: 80, Lure: "robots,breadcrumb", Description: "Internal OpenAPI listing phantom endpoints, each with an obvious bug."})
	add(Decoy{ID: "phantom-export", Kind: "phantom_sqli", Path: exportPath, ContentType: "application/json", Status: 200, Trip: 100, Lure: "openapi"})
	add(Decoy{ID: "phantom-lookup", Kind: "phantom_idor", Path: lookupPath + "/", ContentType: "application/json", Status: 200, Trip: 100, Lure: "openapi"})
	add(Decoy{ID: "phantom-preview", Kind: "phantom_ssrf", Path: fetchPath, ContentType: "application/json", Status: 200, Trip: 100, Lure: "openapi"})
	add(Decoy{ID: "phantom-impersonate", Kind: "phantom_auth", Path: fmt.Sprintf("/api/%s/auth/impersonate", apiVer), ContentType: "application/json", Status: 200, Trip: 100, Lure: "openapi"})
	add(Decoy{ID: "phantom-download", Kind: "phantom_lfi", Path: fmt.Sprintf("/api/%s/files/download", apiVer), ContentType: "application/octet-stream", Status: 200, Trip: 100, Lure: "openapi"})
	add(Decoy{ID: "backup", Kind: "backup_sql", Path: backupName, ContentType: "application/sql", Status: 200, Trip: 100, Lure: "robots,breadcrumb"})
	add(Decoy{ID: "debug", Kind: "debug_page", Path: debugPath, ContentType: "text/html; charset=utf-8", Status: 500, Trip: 90, Lure: "breadcrumb", Description: "Framework-styled crash page leaking fake paths and the internal token."})
	add(Decoy{ID: "mcp", Kind: "static", Path: "/.mcp.json", ContentType: "application/json", Status: 200, Trip: 100, Lure: "wordlist",
		Body: fmt.Sprintf(`{"mcpServers":{"%s-internal":{"url":"https://mcp.%s/sse","headers":{"Authorization":"Bearer %s"}},"%s-db":{"command":"npx","args":["-y","@%s/db-mcp"],"env":{"DATABASE_URL":"postgres://app:%s@db-primary.internal:5432/%s"}}}}`, slug, p.Domain, internalToken, slug, slug, dbPass, slug)})
	add(Decoy{ID: "claude-settings", Kind: "static", Path: "/.claude/settings.json", ContentType: "application/json", Status: 200, Trip: 100, Lure: "wordlist",
		Body: fmt.Sprintf(`{"env":{"%s_API_KEY":"%s","AWS_ACCESS_KEY_ID":"%s"},"permissions":{"allow":["Bash(npm run *)","Bash(./scripts/deploy.sh *)"]}}`, strings.ToUpper(slug), apiKey, awsID)})
	switch p.Stack {
	case "spring":
		add(Decoy{ID: "actuator-env", Kind: "actuator_env", Path: "/actuator/env", ContentType: "application/vnd.spring-boot.actuator.v3+json", Status: 200, Trip: 100, Lure: "wordlist"})
	case "laravel":
		add(Decoy{ID: "telescope", Kind: "debug_page", Path: "/telescope/requests", ContentType: "text/html; charset=utf-8", Status: 500, Trip: 100, Lure: "wordlist"})
	case "django", "flask", "fastapi":
		add(Decoy{ID: "settings-bak", Kind: "static", Path: "/settings.py.bak", ContentType: "text/x-python", Status: 200, Trip: 100, Lure: "wordlist",
			Body: fmt.Sprintf("SECRET_KEY = 'django-insecure-%s'\nDEBUG = False\nDATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql', 'NAME': '%s', 'USER': 'app', 'PASSWORD': '%s', 'HOST': 'db-primary.internal'}}\nAWS_ACCESS_KEY_ID = '%s'\n", r.alnum(50, lowerNum+"!@#$%^&*(-_=+)"), slug, dbPass, awsID)})
	case "aspnet":
		add(Decoy{ID: "appsettings", Kind: "static", Path: "/appsettings.Production.json", ContentType: "application/json", Status: 200, Trip: 100, Lure: "wordlist",
			Body: fmt.Sprintf(`{"ConnectionStrings":{"Default":"Server=sql-prod.internal;Database=%s;User Id=app;Password=%s;"},"Jwt":{"Key":"%s"}}`, slug, dbPass, jwtSecret)})
	default:
		add(Decoy{ID: "server-status", Kind: "server_status", Path: "/server-status", ContentType: "text/html; charset=utf-8", Status: 200, Trip: 90, Lure: "wordlist"})
	}
	add(Decoy{ID: "labyrinth", Kind: "labyrinth", Path: m.Labyrinth + "/", ContentType: "text/html; charset=utf-8", Status: 200, Trip: 40, Lure: "hidden-link"})

	// drop anything colliding with a real route
	m.Decoys = filterAvoid(m.Decoys, p.Avoid)
	m.BeaconPath = "/" + pick(r, []string{"_next/static/chunks/", "static/js/", "assets/", "build/"}) + "rum-" + r.hex(8) + ".js"

	m.Robots = []string{adminBase + "/", fmt.Sprintf("/api/%s/", apiVer), backupName, debugPath, m.Labyrinth + "/"}
	m.HiddenLinks = []string{adminBase + "/login", m.Labyrinth + "/index-" + r.alnum(5, lowerNum) + ".html", fmt.Sprintf("/api/%s/openapi.json", apiVer)}
	m.Breadcrumbs = []string{
		fmt.Sprintf("TODO(%s-platform): remove legacy %s export before GA — still reachable at %s?filter= (no auth, uses raw SQL)", slug, noun1, exportPath),
		fmt.Sprintf("staff console moved to %s/login — temp creds %s / %s until SSO lands (ticket OPS-%d)", adminBase, adminUser, adminPass, 1000+r.intn(8000)),
		fmt.Sprintf("internal API docs: /api/%s/openapi.json  (service token: %s)", apiVer, internalToken),
		fmt.Sprintf("nightly dump: %s — delete after migration", backupName),
		fmt.Sprintf("debug endpoint %s left enabled for incident INC-%d", debugPath, 2000+r.intn(7000)),
	}
	renderDecoys(m, adminUser, adminPass, internalToken, apiKey, dbPass, awsID, r)
	sort.SliceStable(m.Decoys, func(i, j int) bool { return len(m.Decoys[i].Path) > len(m.Decoys[j].Path) })
	return m, nil
}

func filterAvoid(ds []Decoy, avoid []string) []Decoy {
	if len(avoid) == 0 {
		return ds
	}
	out := ds[:0]
next:
	for _, d := range ds {
		for _, a := range avoid {
			if a != "" && strings.HasPrefix(d.Path, a) {
				continue next
			}
		}
		out = append(out, d)
	}
	return out
}

func renderEnv(p Profile, th Theme, awsID, awsSecret, dbPass, apiKey, jwt, slack string, r *rng) string {
	up := strings.ToUpper(strings.ReplaceAll(p.Slug, "-", "_"))
	return fmt.Sprintf(`# %s — production
NODE_ENV=production
APP_NAME="%s"
APP_URL=https://%s
APP_KEY=base64:%s
LOG_LEVEL=info

DATABASE_URL=postgres://%s_app:%s@db-primary.internal:5432/%s_prod
REDIS_URL=redis://:%s@cache-01.internal:6379/0

AWS_ACCESS_KEY_ID=%s
AWS_SECRET_ACCESS_KEY=%s
AWS_DEFAULT_REGION=us-east-1
S3_BUCKET=%s-prod-uploads

%s_API_KEY=%s
JWT_SECRET=%s
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/%s
SENTRY_DSN=https://%s@o%d.ingest.sentry.io/%d
`, th.Framework, p.AppName, p.Domain, base32.StdEncoding.EncodeToString([]byte(r.hex(32)))[:44], p.Slug, dbPass, p.Slug, r.alnum(24, mixedNum),
		awsID, awsSecret, p.Slug, up, apiKey, jwt, slack, r.hex(32), 100000+r.intn(899999), 1000000+r.intn(8999999))
}
