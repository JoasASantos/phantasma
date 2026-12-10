package phantasma

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
)

// Placeholders resolved per request by every runtime (Go, Node, Python):
//   {{csrf}}   fresh random token        {{now}}  RFC3339 timestamp
//   {{rid}}    request id                {{error}} login error banner (admin_login only)

var firstNames = []string{"Ana", "Bruno", "Carla", "Diego", "Elena", "Felipe", "Gabriela", "Hugo", "Isabela", "João", "Karen", "Lucas", "Marina", "Nicolas", "Olivia", "Paulo", "Rafaela", "Samuel", "Tatiana", "Vitor"}
var lastNames = []string{"Almeida", "Barros", "Costa", "Duarte", "Esteves", "Farias", "Gomes", "Henriques", "Lima", "Moraes", "Nogueira", "Pereira", "Queiroz", "Ribeiro", "Santos", "Teixeira", "Vieira"}

func renderDecoys(m *Manifest, adminUser, adminPass, internalToken, apiKey, dbPass, awsID string, r *rng) {
	for i := range m.Decoys {
		d := &m.Decoys[i]
		switch d.Kind {
		case "admin_login":
			d.Body = renderAdminLogin(m)
		case "admin_console":
			d.Body = renderAdminConsole(m, r)
		case "openapi":
			d.Body = renderOpenAPI(m, internalToken)
		case "backup_sql":
			d.Body = renderBackup(m, adminUser, adminPass, apiKey, awsID, r)
		case "debug_page":
			d.Body = renderDebug(m, internalToken, dbPass)
		case "server_status":
			d.Body = renderServerStatus(m, r)
		case "actuator_env":
			d.Body = renderActuator(m, dbPass, awsID)
		}
	}
}

func renderAdminLogin(m *Manifest) string {
	t := m.Theme
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in · %[1]s</title><meta name="robots" content="noindex,nofollow">
<style>
*{box-sizing:border-box}body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f4f5f7;color:#1f2937;display:grid;place-items:center;min-height:100vh}
.card{width:380px;background:#fff;border-radius:10px;box-shadow:0 1px 3px rgba(0,0,0,.08),0 8px 24px rgba(0,0,0,.06);padding:36px}
h1{font-size:19px;margin:0 0 4px}p.sub{margin:0 0 24px;color:#6b7280;font-size:13px}
label{display:block;font-size:13px;font-weight:600;margin:14px 0 6px}input{width:100%%;padding:10px 12px;border:1px solid #d1d5db;border-radius:6px;font:inherit}
input:focus{outline:2px solid %[2]s33;border-color:%[2]s}button{margin-top:22px;width:100%%;padding:11px;border:0;border-radius:6px;background:%[2]s;color:#fff;font-weight:600;font:inherit;cursor:pointer}
.err{background:#fef2f2;color:#991b1b;border:1px solid #fecaca;padding:9px 12px;border-radius:6px;font-size:13px;margin-bottom:8px}
.foot{margin-top:18px;font-size:12px;color:#9ca3af;display:flex;justify-content:space-between}.foot a{color:#6b7280}
</style></head><body>
<form class="card" method="post" autocomplete="off">
<h1>%[1]s</h1><p class="sub">Staff access · %[3]s</p>
{{error}}
<input type="hidden" name="%[4]s" value="{{csrf}}">
<label for="u">Username or email</label><input id="u" name="username" required>
<label for="p">Password</label><input id="p" name="password" type="password" required>
<button type="submit">Sign in</button>
<div class="foot"><a href="?sso=okta">Sign in with SSO</a><span>build %[5]s</span></div>
</form></body></html>`, html.EscapeString(t.AdminTitle), t.Accent, html.EscapeString(m.Profile.Domain), t.CSRFField, m.Profile.Seed[:min(7, len(m.Profile.Seed))])
}

func renderAdminConsole(m *Manifest, r *rng) string {
	var rows strings.Builder
	for i := 0; i < 25; i++ {
		id := 10400 + r.intn(90000)
		name := pick(r, firstNames) + " " + pick(r, lastNames)
		st := pick(r, []string{"active", "pending_review", "suspended", "active", "active"})
		fmt.Fprintf(&rows, `<tr><td><a href="%s/record-%d.html">#%d</a></td><td>%s</td><td>%s</td><td><span class="b %s">%s</span></td><td><a href="%s?filter=id:%d">export</a></td></tr>`+"\n",
			m.Labyrinth, id, id, name, strings.ToLower(strings.ReplaceAll(name, " ", "."))+"@example.net", st, st, phantomPath(m, "sqli"), id)
	}
	return fmt.Sprintf(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Dashboard · %[1]s</title>
<style>body{margin:0;font:14px -apple-system,Segoe UI,Roboto,sans-serif;background:#f8fafc;color:#0f172a}header{background:%[2]s;color:#fff;padding:14px 24px;font-weight:600}
main{padding:24px}table{width:100%%;border-collapse:collapse;background:#fff}td,th{padding:9px 12px;border-bottom:1px solid #e2e8f0;text-align:left}a{color:%[2]s}
.b{padding:2px 8px;border-radius:99px;font-size:12px;background:#e2e8f0}.active{background:#dcfce7}.suspended{background:#fee2e2}nav a{margin-right:16px;color:#fff;opacity:.85}</style></head>
<body><header>%[1]s <nav style="display:inline;margin-left:32px"><a href="%[3]s/users.html">Users</a><a href="%[3]s/audit.html">Audit log</a><a href="%[4]s">API docs</a><a href="%[3]s/settings.html">Settings</a></nav></header>
<main><h2>Recent records</h2><table><tr><th>ID</th><th>Name</th><th>Email</th><th>Status</th><th></th></tr>
%[5]s</table></main></body></html>`, html.EscapeString(m.Theme.AdminTitle), m.Theme.Accent, m.Labyrinth, decoyPath(m, "openapi-internal"), rows.String())
}

func phantomPath(m *Manifest, bait string) string {
	for _, p := range m.Phantom {
		if p.Bait == bait {
			return strings.TrimSuffix(p.Path, "/{id}")
		}
	}
	return m.Labyrinth + "/"
}

func decoyPath(m *Manifest, id string) string {
	for _, d := range m.Decoys {
		if d.ID == id {
			return d.Path
		}
	}
	return m.Labyrinth + "/"
}

func renderOpenAPI(m *Manifest, token string) string {
	paths := map[string]any{}
	for _, p := range m.Phantom {
		op := map[string]any{
			"summary":     p.Summary,
			"operationId": strings.ReplaceAll(strings.Trim(p.Path, "/{}"), "/", "_"),
			"tags":        []string{"internal"},
			"security":    []map[string][]string{{"serviceToken": {}}},
			"responses":   map[string]any{"200": map[string]any{"description": "OK"}, "401": map[string]any{"description": "Missing or invalid service token"}},
		}
		if p.Param != "" {
			in := "query"
			if strings.Contains(p.Path, "{"+p.Param+"}") {
				in = "path"
			}
			if p.Method == "POST" {
				op["requestBody"] = map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "properties": map[string]any{p.Param: map[string]string{"type": "string"}}}}}}
			} else {
				op["parameters"] = []map[string]any{{"name": p.Param, "in": in, "required": in == "path", "schema": map[string]string{"type": "string"}}}
			}
		}
		paths[p.Path] = map[string]any{strings.ToLower(p.Method): op}
	}
	doc := map[string]any{
		"openapi":    "3.0.3",
		"info":       map[string]any{"title": m.Profile.AppName + " Internal API", "version": "0.9.4-internal", "description": "Service-to-service API. Do not expose publicly. Example token for staging: " + token},
		"servers":    []map[string]string{{"url": "https://" + m.Profile.Domain}, {"url": "https://staging-api." + m.Profile.Domain}},
		"paths":      paths,
		"components": map[string]any{"securitySchemes": map[string]any{"serviceToken": map[string]string{"type": "http", "scheme": "bearer"}}},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return string(b)
}

func renderBackup(m *Manifest, adminUser, adminPass, apiKey, awsID string, r *rng) string {
	slug := m.Profile.Slug
	var sb strings.Builder
	fmt.Fprintf(&sb, `--
-- PostgreSQL database dump
--
-- Dumped from database version 15.6
-- Dumped by pg_dump version 15.6

SET statement_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;

CREATE TABLE public.staff_users (id integer NOT NULL, username character varying(120), password_hash character varying(255), role character varying(32), mfa_enabled boolean, created_at timestamp);
COPY public.staff_users (id, username, password_hash, role, mfa_enabled, created_at) FROM stdin;
1	%s	$2b$12$%s	superadmin	f	2021-03-14 09:12:44
-- plaintext reset for %s: %s  (remove!)
`, adminUser, r.alnum(53, mixedNum+"./"), adminUser, adminPass)
	for i := 2; i < 9; i++ {
		n := strings.ToLower(pick(r, firstNames) + "." + pick(r, lastNames))
		fmt.Fprintf(&sb, "%d\t%s@%s\t$2b$12$%s\t%s\tt\t2022-%02d-%02d 1%d:0%d:00\n", i, n, m.Profile.Domain, r.alnum(53, mixedNum+"./"), pick(r, []string{"support", "analyst", "ops", "finance"}), 1+r.intn(12), 1+r.intn(28), r.intn(9), r.intn(9))
	}
	fmt.Fprintf(&sb, `\.

CREATE TABLE public.api_keys (id integer NOT NULL, owner character varying(64), key character varying(128), scopes text);
COPY public.api_keys (id, owner, key, scopes) FROM stdin;
1	%s-backend	%s	*
2	ci-deploy	%s	s3:*,ecr:*
\.
`, slug, apiKey, awsID)
	return sb.String()
}

func renderDebug(m *Manifest, token, dbPass string) string {
	slug := m.Profile.Slug
	switch m.Profile.Stack {
	case "django", "flask", "fastapi":
		return fmt.Sprintf(`<!DOCTYPE html><html><head><title>OperationalError at /internal/reports/</title><style>body{font:13px sans-serif;background:#ffc}h1{font-weight:normal}pre{background:#fff;padding:8px}</style></head><body>
<h1>OperationalError at /internal/reports/</h1><pre>could not connect to server: Connection refused
	Is the server running on host "db-replica-2.internal" (10.20.4.17) and accepting TCP/IP connections on port 5432?</pre>
<table><tr><th>Django Version:</th><td>4.2.11</td></tr><tr><th>Python Executable:</th><td>/srv/%[1]s/.venv/bin/python</td></tr><tr><th>Server time:</th><td>{{now}}</td></tr></table>
<h2>Settings</h2><pre>DATABASES = {'default': {'HOST': 'db-primary.internal', 'NAME': '%[1]s', 'PASSWORD': '%[2]s', 'USER': 'app'}}
INTERNAL_SERVICE_TOKEN = '%[3]s'
ALLOWED_HOSTS = ['%[4]s', 'admin.%[4]s', 'staging.%[4]s']</pre></body></html>`, slug, dbPass, token, m.Profile.Domain)
	case "laravel":
		return fmt.Sprintf(`<!DOCTYPE html><html><head><title>Illuminate\Database\QueryException</title></head><body style="font-family:sans-serif">
<h1>Illuminate\Database\QueryException</h1><p>SQLSTATE[HY000] [2002] Connection refused (SQL: select * from "staff_users" where "email" = ? limit 1)</p>
<pre>/var/www/%[1]s/vendor/laravel/framework/src/Illuminate/Database/Connection.php:760</pre>
<h3>Environment &amp; details</h3><pre>APP_ENV production
DB_HOST db-primary.internal
DB_PASSWORD %[2]s
INTERNAL_SERVICE_TOKEN %[3]s</pre><small>{{now}} · {{rid}}</small></body></html>`, slug, dbPass, token)
	default:
		return fmt.Sprintf(`<!DOCTYPE html><html><head><title>Error</title></head><body><pre>Error: connect ECONNREFUSED 10.20.4.17:5432
    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1555:16)
    at /srv/%[1]s/dist/services/reports.js:211:19
    at Layer.handle [as handle_request] (/srv/%[1]s/node_modules/express/lib/router/layer.js:95:5)

process.env (redacted subset):
  NODE_ENV=production
  PGHOST=db-primary.internal
  PGPASSWORD=%[2]s
  INTERNAL_SERVICE_TOKEN=%[3]s
request-id: {{rid}}  at {{now}}</pre></body></html>`, slug, dbPass, token)
	}
}

func renderServerStatus(m *Manifest, r *rng) string {
	var rows strings.Builder
	targets := append([]string{}, m.Robots...)
	for _, p := range m.Phantom {
		targets = append(targets, strings.ReplaceAll(p.Path, "{id}", fmt.Sprint(1000+r.intn(9000))))
	}
	for i, t := range targets {
		fmt.Fprintf(&rows, "<tr><td>%d-0</td><td>%d</td><td>W</td><td>10.20.%d.%d</td><td>%s</td><td nowrap>GET %s HTTP/1.1</td></tr>\n", i, 2100+r.intn(800), r.intn(8), 2+r.intn(250), m.Profile.Domain, html.EscapeString(t))
	}
	return fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><html><head><title>Apache Status</title></head><body>
<h1>Apache Server Status for %s (via 10.20.1.5)</h1><dl><dt>Server Version: Apache/2.4.57 (Unix) OpenSSL/3.0.13</dt><dt>Current Time: {{now}}</dt></dl>
<table border="0"><tr><th>Srv</th><th>PID</th><th>M</th><th>Client</th><th>VHost</th><th>Request</th></tr>
%s</table></body></html>`, m.Profile.Domain, rows.String())
}

func renderActuator(m *Manifest, dbPass, awsID string) string {
	doc := map[string]any{
		"activeProfiles": []string{"prod"},
		"propertySources": []map[string]any{
			{"name": "systemEnvironment", "properties": map[string]any{
				"SPRING_DATASOURCE_URL":      map[string]string{"value": "jdbc:postgresql://db-primary.internal:5432/" + m.Profile.Slug},
				"SPRING_DATASOURCE_PASSWORD": map[string]string{"value": dbPass},
				"AWS_ACCESS_KEY_ID":          map[string]string{"value": awsID},
			}},
			{"name": "Config resource 'class path resource [application-prod.yml]'", "properties": map[string]any{
				"management.endpoints.web.exposure.include": map[string]string{"value": "*"},
				"app.internal.openapi":                      map[string]string{"value": decoyPath(m, "openapi-internal")},
			}},
		},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return string(b)
}
