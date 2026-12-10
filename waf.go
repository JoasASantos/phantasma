package phantasma

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Tripwires returns every path that only a non-human reaches: decoys, phantom
// API routes, the labyrinth and honeylinks. Point your WAF/SIEM at these.
func (m *Manifest) Tripwires() []string {
	set := map[string]bool{}
	for _, d := range m.Decoys {
		set[strings.TrimSuffix(d.Path, "/")] = true
	}
	for _, p := range m.Phantom {
		set[strings.TrimSuffix(strings.Split(p.Path, "{")[0], "/")] = true
	}
	set[m.Labyrinth] = true
	for _, l := range m.HiddenLinks {
		set[l] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// CanaryValues returns the secrets that must never appear in a request.
func (m *Manifest) CanaryValues() []string {
	var out []string
	for _, c := range m.Canaries {
		if len(c.Value) >= 8 {
			out = append(out, c.Value)
		}
	}
	return out
}

// ExportWAF renders tripwire rules. format: nginx|modsecurity|cloudflare|aws-waf|suricata|iocs.
// action: "log" (recommended: keep the deception running, tag the source) or "block".
func ExportWAF(m *Manifest, format, action string) (string, error) {
	if action == "" {
		action = "log"
	}
	paths, canaries := m.Tripwires(), m.CanaryValues()
	var sb strings.Builder
	switch format {
	case "nginx":
		sb.WriteString("# Phantasma tripwires (nginx). include inside http{}; use $phantasma_trip in server{}.\n")
		sb.WriteString("map $uri $phantasma_trip_path {\n    default 0;\n")
		for _, p := range paths {
			fmt.Fprintf(&sb, "    ~^%s(/|$) 1;\n", regexQuote(p))
		}
		sb.WriteString("}\nmap $request_uri$http_authorization$http_cookie $phantasma_trip_canary {\n    default 0;\n")
		for _, c := range canaries {
			fmt.Fprintf(&sb, "    ~%s 1;\n", regexQuote(c))
		}
		sb.WriteString("}\nmap \"$phantasma_trip_path$phantasma_trip_canary\" $phantasma_trip { default 1; \"00\" 0; }\n")
		sb.WriteString("log_format phantasma '$time_iso8601 $remote_addr \"$request\" \"$http_user_agent\" trip=$phantasma_trip';\n")
		sb.WriteString("# in server{}:\n#   access_log /var/log/nginx/phantasma.log phantasma if=$phantasma_trip;\n")
		if action == "block" {
			sb.WriteString("#   if ($phantasma_trip) { return 444; }\n")
		}
	case "modsecurity":
		disp := "pass,log"
		if action == "block" {
			disp = "deny,status:403,log"
		}
		sb.WriteString("# Phantasma tripwires (ModSecurity v3 / Coraza)\nSecAction \"id:4190000,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR}\"\n")
		fmt.Fprintf(&sb, "SecRule REQUEST_FILENAME \"@pm %s\" \"id:4190001,phase:1,%s,msg:'Phantasma decoy touched',tag:'phantasma/decoy',setvar:ip.phantasma=1,expirevar:ip.phantasma=86400\"\n", strings.Join(paths, " "), disp)
		fmt.Fprintf(&sb, "SecRule ARGS|REQUEST_HEADERS|REQUEST_COOKIES|REQUEST_BODY \"@pm %s\" \"id:4190002,phase:2,%s,msg:'Phantasma canary credential replayed',tag:'phantasma/canary',setvar:ip.phantasma=1,expirevar:ip.phantasma=86400\"\n", strings.Join(canaries, " "), disp)
		fmt.Fprintf(&sb, "SecRule IP:PHANTASMA \"@eq 1\" \"id:4190003,phase:1,%s,msg:'Source previously tripped a Phantasma decoy',tag:'phantasma/flagged'\"\n", disp)
	case "cloudflare":
		var ps, cs []string
		for _, p := range paths {
			ps = append(ps, fmt.Sprintf("starts_with(http.request.uri.path, %q)", p))
		}
		for _, c := range canaries {
			cs = append(cs, fmt.Sprintf("http.request.full_uri contains %q or any(http.request.headers.values[*] contains %q)", c, c))
		}
		fmt.Fprintf(&sb, "# Cloudflare custom rule expression (action: %s; use 'log' or 'managed_challenge' to keep the deception)\n(%s) or (%s)\n", action, strings.Join(ps, " or "), strings.Join(cs, " or "))
	case "aws-waf":
		var stmts []map[string]any
		for _, p := range paths {
			stmts = append(stmts, map[string]any{"ByteMatchStatement": map[string]any{"SearchString": p, "FieldToMatch": map[string]any{"UriPath": map[string]any{}}, "PositionalConstraint": "STARTS_WITH", "TextTransformations": []map[string]any{{"Priority": 0, "Type": "URL_DECODE"}}}})
		}
		for _, c := range canaries {
			for _, f := range []map[string]any{{"QueryString": map[string]any{}}, {"Body": map[string]any{"OversizeHandling": "CONTINUE"}}, {"SingleHeader": map[string]any{"Name": "authorization"}}} {
				stmts = append(stmts, map[string]any{"ByteMatchStatement": map[string]any{"SearchString": c, "FieldToMatch": f, "PositionalConstraint": "CONTAINS", "TextTransformations": []map[string]any{{"Priority": 0, "Type": "URL_DECODE"}}}})
			}
		}
		act := map[string]any{"Count": map[string]any{}}
		if action == "block" {
			act = map[string]any{"Block": map[string]any{}}
		}
		rule := map[string]any{"Name": "phantasma-tripwires", "Priority": 0, "Action": act,
			"Statement":        map[string]any{"OrStatement": map[string]any{"Statements": stmts}},
			"RuleLabels":       []map[string]string{{"Name": "phantasma:tripped"}},
			"VisibilityConfig": map[string]any{"SampledRequestsEnabled": true, "CloudWatchMetricsEnabled": true, "MetricName": "phantasma-tripwires"}}
		b, _ := json.MarshalIndent(rule, "", "  ")
		sb.Write(b)
		sb.WriteString("\n")
	case "suricata":
		sid := 4190100
		for _, p := range paths {
			fmt.Fprintf(&sb, "alert http any any -> $HOME_NET any (msg:\"PHANTASMA decoy touched %s\"; flow:established,to_server; http.uri; content:\"%s\"; startswith; classtype:web-application-attack; sid:%d; rev:1;)\n", p, p, sid)
			sid++
		}
		for _, c := range canaries {
			fmt.Fprintf(&sb, "alert http any any -> $HOME_NET any (msg:\"PHANTASMA canary credential replayed\"; flow:established,to_server; content:\"%s\"; classtype:credential-theft; sid:%d; rev:1;)\n", c, sid)
			sid++
		}
	case "iocs":
		b, _ := json.MarshalIndent(map[string]any{"tripwire_paths": paths, "canary_values": canaries, "sinkhole_host": m.Sinkhole, "beacon_path": m.BeaconPath}, "", "  ")
		sb.Write(b)
		sb.WriteString("\n")
	default:
		return "", fmt.Errorf("unknown format %q (nginx|modsecurity|cloudflare|aws-waf|suricata|iocs)", format)
	}
	return sb.String(), nil
}

func regexQuote(s string) string {
	r := strings.NewReplacer(".", `\.`, "?", `\?`, "+", `\+`, "*", `\*`, "(", `\(`, ")", `\)`, "[", `\[`, "]", `\]`, "{", `\{`, "}", `\}`, "^", `\^`, "$", `\$`, "|", `\|`, " ", `\ `)
	return r.Replace(s)
}
