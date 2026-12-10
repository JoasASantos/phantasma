package phantasma

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"
)

// Event is emitted on every state change worth alerting on.
type Event struct {
	Time     time.Time `json:"time"`
	Type     string    `json:"type"` // level|trip|canary|bait|stall
	Client   *Client   `json:"-"`
	IP       string    `json:"ip"`
	Key      string    `json:"client"`
	Level    string    `json:"level"`
	Score    float64   `json:"score"`
	LLM      bool      `json:"llm"`
	Families []string  `json:"families,omitempty"`
	Path     string    `json:"path,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// EventSink receives events. It must not block.
type EventSink func(Event)

func (e *Engine) emit(ev Event) {
	if e.cfg.Events == nil {
		return
	}
	ev.Time = time.Now().UTC()
	if c := ev.Client; c != nil {
		// some callers hold c.mu, others do not
		if c.mu.TryLock() {
			defer c.mu.Unlock()
		}
		ev.IP, ev.Key, ev.Level, ev.Score, ev.LLM = c.IP, c.Key, c.Level.String(), c.Score, c.LLM
		ev.Families = append([]string(nil), c.Families...)
	}
	e.cfg.Events(ev)
}

// JSONLSink writes one JSON object per line (SIEM friendly).
func JSONLSink(w io.Writer) EventSink {
	var mu sync.Mutex
	enc := json.NewEncoder(w)
	return func(ev Event) {
		mu.Lock()
		defer mu.Unlock()
		_ = enc.Encode(ev)
	}
}

// WebhookSink POSTs events asynchronously (Slack/Teams/SOAR); drops when saturated.
func WebhookSink(url string, minType ...string) EventSink {
	ch := make(chan Event, 256)
	want := map[string]bool{}
	for _, t := range minType {
		want[t] = true
	}
	go func() {
		cl := &http.Client{Timeout: 5 * time.Second}
		for ev := range ch {
			b, _ := json.Marshal(ev)
			if resp, err := cl.Post(url, "application/json", bytes.NewReader(b)); err == nil {
				resp.Body.Close()
			}
		}
	}()
	return func(ev Event) {
		if len(want) > 0 && !want[ev.Type] {
			return
		}
		select {
		case ch <- ev:
		default:
		}
	}
}

// MultiSink fans out to several sinks.
func MultiSink(s ...EventSink) EventSink {
	return func(ev Event) {
		for _, f := range s {
			if f != nil {
				f(ev)
			}
		}
	}
}

// StatusHandler serves engine state as JSON for dashboards. Protect it.
func (e *Engine) StatusHandler(token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token == "" || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		type row struct {
			Key, IP, Level string
			Score          float64
			LLM            bool
			Requests       int
			Families       []string
			ConfirmedBy    string
			Signals        []Signal
			LastSeen       time.Time
		}
		var rows []row
		for _, c := range e.Clients() {
			c.mu.Lock()
			if c.Level > Clean {
				rows = append(rows, row{c.Key, c.IP, c.Level.String(), c.Score, c.LLM, c.Requests, c.Families, c.ConfirmedBy, append([]Signal(nil), c.Signals...), c.LastSeen})
			}
			c.mu.Unlock()
		}
		e.stats.Lock()
		st := map[string]int{"trips": e.stats.Trips, "baits": e.stats.Baits, "stalls": e.stats.Stalls, "labyrinth_pages": e.stats.Labyrinth, "payloads_shielded": e.stats.Shielded}
		e.stats.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"mode": e.cfg.Mode, "stats": st, "clients": rows})
	})
}
