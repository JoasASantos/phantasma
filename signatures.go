package phantasma

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

//go:embed signatures/signatures.json
var signaturesJSON []byte

type sigRule struct {
	ID     string `json:"id"`
	Re     string `json:"re"`
	NameRe string `json:"name_re"`
	Flags  string `json:"flags"`
	Weight int    `json:"weight"`
	Family string `json:"family"`
	re     *regexp.Regexp
}

type sigFile struct {
	Version        string            `json:"version"`
	UserAgents     []sigRule         `json:"user_agents"`
	Headers        []sigRule         `json:"headers"`
	ProbeMarkers   []sigRule         `json:"probe_markers"`
	AttackClasses  map[string]string `json:"attack_classes"`
	SensitivePaths []string          `json:"sensitive_paths"`
}

type signatures struct {
	version   string
	ua        []sigRule
	headers   []sigRule
	markers   []sigRule
	classes   []attackClass
	sensitive map[string]bool
}

type attackClass struct {
	name string
	re   *regexp.Regexp
}

func compileRule(r *sigRule, pattern string) {
	flags := ""
	if strings.Contains(r.Flags, "i") {
		flags = "(?i)"
	}
	r.re = regexp.MustCompile(flags + pattern)
}

func loadSignatures(raw []byte) *signatures {
	var f sigFile
	if err := json.Unmarshal(raw, &f); err != nil {
		panic("phantasma: embedded signatures are invalid: " + err.Error())
	}
	s := &signatures{version: f.Version, sensitive: map[string]bool{}}
	for _, r := range f.UserAgents {
		compileRule(&r, r.Re)
		s.ua = append(s.ua, r)
	}
	for _, r := range f.Headers {
		r.Flags = "i"
		compileRule(&r, r.NameRe)
		s.headers = append(s.headers, r)
	}
	for _, r := range f.ProbeMarkers {
		compileRule(&r, r.Re)
		s.markers = append(s.markers, r)
	}
	names := make([]string, 0, len(f.AttackClasses))
	for k := range f.AttackClasses {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		s.classes = append(s.classes, attackClass{name: k, re: regexp.MustCompile("(?i)" + f.AttackClasses[k])})
	}
	for _, p := range f.SensitivePaths {
		s.sensitive[strings.ToLower(p)] = true
	}
	return s
}

var defaultSignatures = loadSignatures(signaturesJSON)
