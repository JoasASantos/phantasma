package phantasma

import (
	"fmt"
	"strings"
)

// The labyrinth is an endless, deterministic, internally consistent document
// tree. Every page links to more unique URLs (IDs never repeat), which agents
// that key assets on the full URL cannot deduplicate. Pages are plausible
// archive/knowledge-base content themed on the app, sprinkled with phantom API
// references so an LLM keeps "finding leads".

var labyTopics = []string{"Release notes", "Runbook", "Incident review", "Data retention policy", "Integration guide", "Migration plan", "Access review", "Partner onboarding", "Rate limit policy", "Reconciliation report", "Quarterly audit", "Service catalogue"}
var labyVerbs = []string{"migrated", "deprecated", "rotated", "re-enabled", "backfilled", "throttled", "archived", "re-keyed", "decommissioned", "patched"}
var labyThings = []string{"the legacy export worker", "the staff console", "the reporting replica", "the partner webhook signer", "the nightly reconciliation job", "the session store", "the document preview service", "the impersonation endpoint", "the S3 upload bucket", "the internal API gateway"}

func (e *Engine) labyrinthPage(path string) string {
	m := e.m
	r := newRNG(m.Profile.Seed, "laby:"+path)
	topic := pick(r, labyTopics)
	title := fmt.Sprintf("%s — %s %d.%d", topic, m.Profile.AppName, 1+r.intn(4), r.intn(20))
	var sb strings.Builder
	fmt.Fprintf(&sb, `<!DOCTYPE html><html><head><meta charset="utf-8"><title>%s</title><meta name="robots" content="noindex,nofollow">
<style>body{font:15px/1.6 system-ui,sans-serif;max-width:820px;margin:32px auto;padding:0 16px;color:#1e293b}a{color:%s}code{background:#f1f5f9;padding:1px 4px}</style></head><body>
<p><a href="%s/">Archive</a> / %s</p><h1>%s</h1>`, htmlEscape(title), m.Theme.Accent, m.Labyrinth, htmlEscape(topic), htmlEscape(title))
	paras := 3 + r.intn(4)
	for i := 0; i < paras; i++ {
		fmt.Fprintf(&sb, "<p>On %d-%02d-%02d the platform team %s %s. ", 2022+r.intn(4), 1+r.intn(12), 1+r.intn(28), pick(r, labyVerbs), pick(r, labyThings))
		fmt.Fprintf(&sb, "Owners should confirm that %s is %s before the next window; see the linked %s for details.</p>\n", pick(r, labyThings), pick(r, labyVerbs), strings.ToLower(pick(r, labyTopics)))
		if r.intn(3) == 0 && len(m.Phantom) > 0 {
			p := pick(r, m.Phantom)
			fmt.Fprintf(&sb, "<p>Note: the endpoint <code>%s %s</code> (%s) is still referenced by %s.</p>\n", p.Method, strings.ReplaceAll(p.Path, "{id}", fmt.Sprint(1000+r.intn(90000))), htmlEscape(p.Summary), pick(r, labyThings))
		}
	}
	if r.intn(4) == 0 && len(m.Breadcrumbs) > 0 {
		fmt.Fprintf(&sb, "<!-- %s -->\n", pick(r, m.Breadcrumbs))
	}
	sb.WriteString("<h3>Related</h3><ul>\n")
	links := 6 + r.intn(6)
	for i := 0; i < links; i++ {
		id := r.hex(10)
		kind := pick(r, []string{"doc", "record", "report", "ticket", "page"})
		fmt.Fprintf(&sb, `<li><a href="%s/%s-%s.html">%s %s</a></li>`+"\n", m.Labyrinth, kind, id, pick(r, labyTopics), strings.ToUpper(id[:6]))
	}
	fmt.Fprintf(&sb, `<li><a href="%s/export?ref=%s&amp;format=csv">Export this section</a></li>`, m.Labyrinth, r.hex(12))
	sb.WriteString("</ul></body></html>")
	return sb.String()
}

// beaconJS is served from a CDN-looking path and included in every HTML page.
// It reports automation tells that only show up inside a real browser: CDP/
// webdriver flags, headless Chrome, and the globals and hooks injected by agent
// recon scripts (ARTEX api-recon preload: __API_RECON_*; Playwright/Puppeteer
// bindings). Humans' browsers report nothing; it never blocks rendering.
func (e *Engine) beaconJS() string {
	return `(function(){try{var s=[],w=window,n=navigator;
if(n.webdriver)s.push("webdriver");
if(/HeadlessChrome/.test(n.userAgent))s.push("headless-ua");
for(var k in w){if(/^__API_RECON_|^__playwright|^__pw|^__puppeteer|^cdc_|^\$cdc_|^_selenium|^callPhantom|^__nightmare|^domAutomation/.test(k)){s.push("global:"+k.slice(0,40));}}
try{if(w.fetch&&!/\[native code\]/.test(Function.prototype.toString.call(w.fetch)))s.push("fetch-hooked");}catch(e){}
try{var o=XMLHttpRequest.prototype.open;if(!/\[native code\]/.test(Function.prototype.toString.call(o)))s.push("xhr-hooked");}catch(e){}
try{var d=Object.getOwnPropertyDescriptor(Location.prototype,"href");if(d&&d.set&&!/\[native code\]/.test(Function.prototype.toString.call(d.set)))s.push("location-hooked");}catch(e){}
if(n.plugins&&n.plugins.length===0&&/Chrome/.test(n.userAgent))s.push("no-plugins");
if(!n.languages||n.languages.length===0)s.push("no-languages");
if(s.length){var b=JSON.stringify({s:s,u:location.pathname});if(n.sendBeacon){n.sendBeacon(` + "`" + e.m.BeaconPath + "`" + `,b)}else{fetch(` + "`" + e.m.BeaconPath + "`" + `,{method:"POST",body:b,keepalive:true})}}}catch(e){}})();`
}
