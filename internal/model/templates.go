package model

import (
	"fmt"
	"regexp"
	"strings"
)

// SiteTemplates are the one-click presets offered on the Rules tab.
var SiteTemplates = []string{"lan_only", "maintenance", "www_redirect", "static", "spa", "security_headers",
	"metrics_endpoint", "fa_authelia", "fa_authentik", "fa_tinyauth", "fa_oauth2-proxy"}

// MaintenanceHTML is the page of the "maintenance" template.
const MaintenanceHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Maintenance</title>
<style>body{font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f8fafc;color:#0f172a}main{max-width:32rem;padding:2rem;text-align:center}</style>
</head><body><main><h1>We'll be right back</h1><p>This service is under maintenance. Please try again in a few minutes.</p></main></body></html>`

var slugRe = regexp.MustCompile(`[^a-z0-9-]+`)

// Slug makes a directory-safe name.
func Slug(s string) string {
	s = strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if s == "" {
		return "site"
	}
	return s
}

// NewRuleID returns an ID not used by the site's rules.
func (o *SiteOptions) NewRuleID() string {
	for i := len(o.Rules) + 1; ; i++ {
		id := fmt.Sprintf("r%d", i)
		if o.Rule(id) < 0 {
			return id
		}
	}
}

// Rule returns the index of rule id, or -1.
func (o *SiteOptions) Rule(id string) int {
	for i, r := range o.Rules {
		if r.ID == id {
			return i
		}
	}
	return -1
}

// ApplyTemplate changes the site according to a preset. Rules are added at
// the top so they win over earlier ones; the user can reorder them.
func ApplyTemplate(s *Site, name string) error {
	o := &s.Opts
	add := func(r Rule) {
		r.ID = o.NewRuleID()
		o.Rules = append([]Rule{r}, o.Rules...)
	}
	switch name {
	case "lan_only":
		s.LANOnly = true
	case "maintenance":
		add(Rule{Group: GroupHandle, Action: "caddyfile", Comment: "Maintenance page (disable this rule when done)",
			Raw: "header Content-Type \"text/html; charset=utf-8\"\nheader Retry-After 300\nrespond <<HTML\n" + MaintenanceHTML + "\nHTML 503"})
	case "www_redirect":
		var apex string
		for _, h := range s.Hosts {
			if !strings.HasPrefix(h, "www.") && !strings.HasPrefix(h, "*.") {
				apex = h
				break
			}
		}
		if apex == "" {
			return fmt.Errorf("the site needs a host without www. first")
		}
		www := "www." + apex
		found := false
		for _, h := range s.Hosts {
			found = found || h == www
		}
		if !found {
			s.Hosts = append(s.Hosts, www)
		}
		add(Rule{Group: GroupHandle, Conds: []Cond{{Type: "host", Value: www}}, Action: "redir",
			To: "https://" + apex + "{uri}", Code: 308, Comment: "www → " + apex})
	case "static", "spa":
		r := Rule{Group: GroupHandle, Action: "file_server", Root: "/srv/" + Slug(s.Name), Comment: "Static files"}
		if name == "spa" {
			r.SPA, r.Comment = true, "Single-page app (unknown paths → /index.html)"
		}
		add(r)
	case "security_headers":
		o.Headers.Security = true
	case "metrics_endpoint":
		// Prometheus endpoint reachable from private networks only.
		add(Rule{Group: GroupHandle, Conds: []Cond{{Type: "path", Value: "/metrics"}, {Type: "remote_ip", Value: "private_ranges"}},
			Action: "caddyfile", Raw: "metrics", Comment: "Prometheus /metrics (LAN only)"})
	default:
		preset, ok := strings.CutPrefix(name, "fa_")
		fa, found := ForwardAuthPresets[preset]
		if !ok || !found {
			return fmt.Errorf("unknown template %q", name)
		}
		if cur := o.Access.ForwardAuth; cur != nil && cur.Preset == preset {
			fa.Upstream = cur.Upstream // keep the address the user already set
		}
		o.Access.ForwardAuth = &fa
	}
	return nil
}
