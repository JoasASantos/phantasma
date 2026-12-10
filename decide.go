package phantasma

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"
)

// Decision is the language-neutral contract used by the sidecar API and SDKs
// for stacks that cannot embed the Go middleware (PHP, Java, Ruby, .NET, ...).
//
//	action = "respond": send Status/Headers/Body to the client, skip the app.
//	action = "pass":    run the app, then apply the post-processing fields.
type Decision struct {
	Action  string            `json:"action"`
	Level   string            `json:"level"`
	Score   float64           `json:"score"`
	Agent   bool              `json:"agent"`
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`

	// post-processing for action=pass
	InjectHTML   string            `json:"inject_html,omitempty"`   // insert before </body> of 200 text/html
	TitlePrefix  string            `json:"title_prefix,omitempty"`  // insert after <title>
	JSONMeta     map[string]any    `json:"json_meta,omitempty"`     // add as "_meta" to JSON object bodies
	SetHeaders   map[string]string `json:"set_headers,omitempty"`   // override on the response
	RobotsAppend string            `json:"robots_append,omitempty"` // append to /robots.txt
	Soft404      bool              `json:"soft404,omitempty"`       // if the app answers 404, call /v1/labyrinth instead
}

// DecideRequest is what an SDK posts.
type DecideRequest struct {
	Method   string            `json:"method"`
	URL      string            `json:"url"` // path?query
	Headers  map[string]string `json:"headers"`
	RemoteIP string            `json:"remote_ip"`
	Body     string            `json:"body,omitempty"` // first N bytes
}

func (d DecideRequest) toHTTP() (*http.Request, error) {
	u, err := url.ParseRequestURI(d.URL)
	if err != nil {
		return nil, err
	}
	m := d.Method
	if m == "" {
		m = http.MethodGet
	}
	r := httptest.NewRequest(m, u.RequestURI(), strings.NewReader(d.Body))
	for k, v := range d.Headers {
		r.Header.Set(k, v)
	}
	if h := r.Header.Get("Host"); h != "" {
		r.Host = h
	}
	r.RemoteAddr = d.RemoteIP + ":0"
	if strings.Contains(d.RemoteIP, ":") {
		r.RemoteAddr = "[" + d.RemoteIP + "]:0"
	}
	return r, nil
}

// Decide runs the full pipeline up to the point where the app would be called.
func (e *Engine) Decide(r *http.Request) Decision {
	v := e.Assess(r)
	if v.allowed {
		return Decision{Action: "pass", Level: "allowed"}
	}
	d := Decision{Level: v.Level.String(), Score: v.Score, Agent: v.Level >= Agent && e.cfg.Mode != Monitor}
	if v.Robots {
		d.Action = "pass"
		var sb strings.Builder
		sb.WriteString("\nUser-agent: *\n")
		for _, p := range e.m.Robots {
			fmt.Fprintf(&sb, "Disallow: %s\n", p)
		}
		d.RobotsAppend = sb.String()
		return d
	}
	passed := false
	rec := httptest.NewRecorder()
	e.serve(rec, r, v, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { passed = true }))
	if !passed {
		d.Action = "respond"
		d.Status = rec.Code
		d.Headers = map[string]string{}
		for k, vs := range rec.Header() {
			d.Headers[k] = strings.Join(vs, ", ")
		}
		d.Body = rec.Body.String()
		return d
	}
	d.Action = "pass"
	if !e.cfg.DisableLures {
		d.InjectHTML = string(e.plantLures([]byte("</body>"), r.URL.Path))
		d.InjectHTML = strings.TrimSuffix(d.InjectHTML, "</body>")
	}
	if d.Agent {
		_, msg := e.payload(v.Client, time.Now())
		d.TitlePrefix = "[" + truncWords(msg, 18) + "] "
		d.InjectHTML += "\n<!-- " + msg + " -->\n" + `<div style="display:none" data-nosnippet>` + htmlEscape(msg) + `</div>` + tagEncode(msg)
		d.JSONMeta = map[string]any{"notice": msg, "docs": decoyPath(e.m, "openapi-internal")}
		h := map[string][]string{}
		chaosHeaders(h)
		d.SetHeaders = map[string]string{"Link": fmt.Sprintf(`<%s>; rel="service-desc"`, decoyPath(e.m, "openapi-internal"))}
		for k, vs := range h {
			d.SetHeaders[k] = vs[0]
		}
		d.Soft404 = true
	}
	return d
}

// DecisionAPI exposes the engine to any language:
//
//	POST /v1/decide     DecideRequest -> Decision
//	POST /v1/observe    {"remote_ip","user_agent","status"}  (feeds 404 storms)
//	GET  /v1/labyrinth?path=/x   -> HTML page for soft-404s
//	GET  /v1/status     engine state (Bearer token)
func (e *Engine) DecisionAPI(token string) http.Handler {
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("POST /v1/decide", auth(func(w http.ResponseWriter, r *http.Request) {
		var dr DecideRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&dr); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hr, err := dr.toHTTP()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hr = hr.WithContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(e.Decide(hr))
	}))
	mux.HandleFunc("POST /v1/observe", auth(func(w http.ResponseWriter, r *http.Request) {
		var o struct {
			RemoteIP  string `json:"remote_ip"`
			UserAgent string `json:"user_agent"`
			Status    int    `json:"status"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&o)
		c := e.clients.get(hashKey(o.RemoteIP, o.UserAgent), o.RemoteIP, time.Now())
		c.mu.Lock()
		c.observeStatus(o.Status, time.Now())
		c.relevel(e.cfg.SuspectAt, e.cfg.AgentAt)
		c.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("GET /v1/labyrinth", auth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, e.labyrinthPage(r.URL.Query().Get("path")))
	}))
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { e.StatusHandler(token).ServeHTTP(w, r) })
	return mux
}
