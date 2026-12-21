package web

import (
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/model"
)

var funcs = template.FuncMap{
	"join":  strings.Join,
	"lower": strings.ToLower,
	"time": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.Local().Format("2006-01-02 15:04:05")
	},
	// tptr formats an optional time.
	"tptr": func(t *time.Time) string {
		if t == nil || t.IsZero() {
			return "—"
		}
		return t.Local().Format("2006-01-02 15:04")
	},
	"bytes": func(n int64) string {
		switch {
		case n >= 1<<20:
			return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
		case n >= 1<<10:
			return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
		}
		return fmt.Sprintf("%d B", n)
	},
	"date": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.Local().Format("2006-01-02")
	},
	"ago": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		d := time.Since(t).Round(time.Second)
		switch {
		case d < time.Minute:
			return fmt.Sprintf("%ds", int(d.Seconds()))
		case d < time.Hour:
			return fmt.Sprintf("%dm", int(d.Minutes()))
		case d < 48*time.Hour:
			return fmt.Sprintf("%dh", int(d.Hours()))
		}
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	},
	"short": func(s string) string {
		if len(s) > 12 {
			return s[:12]
		}
		return s
	},
	"tlsModes": func() []model.TLSMode { return model.AllTLSModes },
	"str":      func(v any) string { return fmt.Sprint(v) },
	"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[fmt.Sprint(kv[i])] = kv[i+1]
		}
		return m
	},
	"has": func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	},
	"op":          func(b byte) string { return string(b) },
	"condTypes":   func() []string { return model.CondTypes },
	"ruleActions": func() []string { return model.RuleActions },
	"lbPolicies":  func() []string { return model.LBPolicies },
	"inc":         func(i int) int { return i + 1 },
	"condText":    condText,
	"actionText":  actionText,
	"itoa":        func(i int) string { return fmt.Sprint(i) },
	"list4":       func() []string { return []string{"1.1", "2", "h2c", "3"} },
	"list3":       func() []string { return []string{model.GroupHandle, model.GroupRoute, model.GroupHandlePath} },
	"codes5":      func() []int { return []int{302, 301, 307, 308, 303} },
	"uriOps":      func() []string { return []string{"strip_prefix", "strip_suffix", "replace", "path_regexp"} },
	"ruleOf":      func(m model.NamedMatcher) model.Rule { return model.Rule{Conds: m.Conds} },
	"keyTypes":    func() []string { return model.KeyTypes },
	"logOutputs":  func() []string { return model.LogOutputs },
	"logFormats":  func() []string { return model.LogFormats },
	"logLevels":   func() []string { return model.LogLevels },
	"filterOps":   func() []string { return model.LogFilterOps },
	"autoHTTPS":   func() []string { return model.AutoHTTPSModes },
	"ppPolicies":  func() []string { return model.ProxyProtocolPolicies },
	"protocols":   func() []string { return []string{"h1", "h2", "h2c", "h3"} },
	"num": func(f float64) string {
		switch {
		case f >= 1e6:
			return fmt.Sprintf("%.1fM", f/1e6)
		case f >= 1e4:
			return fmt.Sprintf("%.1fk", f/1e3)
		case f == float64(int64(f)):
			return fmt.Sprint(int64(f))
		}
		return fmt.Sprintf("%.2f", f)
	},
	"ms":      func(f float64) string { return fmt.Sprintf("%.1f", f) },
	"durMS":   func(sec float64) string { return fmt.Sprintf("%.1f", sec*1000) },
	"hhmmss":  func(t time.Time) string { return t.Local().Format("15:04:05") },
	"daytime": func(t time.Time) string { return t.Local().Format("02.01 15:04:05") },
	"statusClass": func(code int) string {
		switch {
		case code >= 500:
			return "pill-red"
		case code >= 400:
			return "pill-amber"
		case code >= 300:
			return "pill-gray"
		}
		return "pill-green"
	},
	"levelClass": func(l string) string {
		switch l {
		case "error", "panic", "fatal":
			return "pill-red"
		case "warn":
			return "pill-amber"
		}
		return "pill-gray"
	},
	"code": func(m map[int]float64, class int) float64 { return m[class] },
	"list": func(v ...string) []string { return v },
	"trunc": func(s string, n int) string {
		if r := []rune(s); len(r) > n {
			return string(r[:n]) + "…"
		}
		return s
	},
	// until renders the time left until t ("12h", "30d", "-2h" if past).
	"until": func(t time.Time) string {
		d := time.Until(t).Round(time.Minute)
		sign := ""
		if d < 0 {
			sign, d = "-", -d
		}
		switch {
		case d < time.Hour:
			return fmt.Sprintf("%s%dm", sign, int(d.Minutes()))
		case d < 72*time.Hour:
			return fmt.Sprintf("%s%dh", sign, int(d.Hours()))
		}
		return fmt.Sprintf("%s%dd", sign, int(d.Hours()/24))
	},
}

// condText summarizes a rule's condition for the rules table.
func condText(r model.Rule) string {
	if r.Matcher != "" {
		return "@" + r.Matcher
	}
	if len(r.Conds) == 0 {
		return "*"
	}
	var parts []string
	for _, c := range r.Conds {
		t := c.Type
		if c.Name != "" {
			t += " " + c.Name
		}
		t += " " + c.Value
		if c.Not {
			t = "not " + t
		}
		parts = append(parts, t)
	}
	return strings.Join(parts, " AND ")
}

// actionText summarizes a rule's action.
func actionText(r model.Rule) string {
	switch r.Action {
	case "proxy":
		return "→ " + r.Upstreams
	case "redir":
		return fmt.Sprintf("redir %s %d", r.To, r.Code)
	case "respond":
		b := r.Body
		if len(b) > 40 {
			b = b[:40] + "…"
		}
		return fmt.Sprintf("respond %d %q", r.Code, b)
	case "error":
		return fmt.Sprintf("error %d", r.Code)
	case "file_server":
		s := "files " + r.Root
		if r.SPA {
			s += " (SPA)"
		}
		return s
	case "php":
		return "php " + r.Upstreams + " " + r.Root
	case "rewrite":
		return "rewrite " + r.To
	case "uri":
		return "uri " + r.URIOp + " " + r.URIArgs
	case "caddyfile":
		first, _, _ := strings.Cut(strings.TrimSpace(r.Raw), "\n")
		return "caddyfile: " + first
	}
	return r.Action
}
