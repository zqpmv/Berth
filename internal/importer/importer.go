// Package importer turns an existing Caddyfile into panel objects: sites,
// snippets and global options. Simple sites become structured sites (hosts,
// upstreams, TLS mode); every directive the panel has no form for is kept,
// as written, in the site's Caddyfile fragment, which Caddy itself adapts
// and the fragment policy checks when the plan is compiled.
package importer

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/caddy-panel/caddy-panel/internal/caddycfg"
	"github.com/caddy-panel/caddy-panel/internal/model"
)

// Note explains something that was not imported as-is.
type Note struct {
	Where string // "global", a snippet or site name
	Text  string
	Skip  bool // the whole item was skipped
}

// Plan is what an import would create.
type Plan struct {
	Sites     []model.Site
	Snippets  []model.Snippet
	Server    model.ServerOptions // the current options with imported ones applied
	ServerSet []string            // names of imported global options
	ACMEEmail string
	LocalCert bool // local_certs: make the internal CA the default TLS mode
	Notes     []Note
}

// Existing describes what the panel already has.
type Existing struct {
	HostOwner func(host string) string // "" when free
	Snippets  map[string]string        // id → body
	Server    model.ServerOptions
}

func (p *Plan) note(where, f string, a ...any) {
	p.Notes = append(p.Notes, Note{Where: where, Text: fmt.Sprintf(f, a...)})
}

func (p *Plan) skip(where, f string, a ...any) {
	p.Notes = append(p.Notes, Note{Where: where, Text: fmt.Sprintf(f, a...), Skip: true})
}

// Parse builds a plan. The text should already be known to adapt (the web
// handler sends it to Caddy first, so syntax errors come from Caddy).
func Parse(text string, ex Existing) (Plan, error) {
	plan := Plan{Server: ex.Server}
	items, err := caddycfg.SplitItems(text)
	if err != nil {
		return plan, err
	}
	// A Caddyfile with a single site may omit the braces.
	if len(items) > 0 && !anyBlock(items) {
		body := make([]string, 0, len(items)-1)
		for _, it := range items[1:] {
			body = append(body, it.Head)
		}
		items = []caddycfg.Item{{Head: items[0].Head, Body: strings.Join(body, "\n"), HasBlock: true, Line: items[0].Line}}
	}
	seenHost := map[string]string{}
	for i, it := range items {
		switch {
		case it.HasBlock && it.Head == "" && i == 0:
			plan.global(it.Body)
		case !it.HasBlock:
			plan.skip("line "+strconv.Itoa(it.Line), "top-level %q is not a site block and was not imported", it.Head)
		case strings.HasPrefix(it.Head, "(") && strings.HasSuffix(it.Head, ")"):
			plan.snippet(it.Head[1:len(it.Head)-1], model.SnippetImport, it.Body, ex)
		case strings.HasPrefix(it.Head, "&(") && strings.HasSuffix(it.Head, ")"):
			plan.snippet(it.Head[2:len(it.Head)-1], model.SnippetRoute, it.Body, ex)
		default:
			plan.site(it, ex, seenHost)
		}
	}
	if err := plan.Server.Validate(); err != nil {
		plan.note("global", "global options were not imported: %v", err)
		plan.Server, plan.ServerSet = ex.Server, nil
	}
	return plan, nil
}

func anyBlock(items []caddycfg.Item) bool {
	for _, it := range items {
		if it.HasBlock {
			return true
		}
	}
	return false
}

func (p *Plan) snippet(name, kind, body string, ex Existing) {
	where := "snippet " + name
	if !model.ValidName(name) {
		p.skip(where, "name %q is not supported (use lowercase letters, digits, - and _); sites importing it will fail to compile", name)
		return
	}
	sn := model.Snippet{ID: name, Kind: kind, Body: strings.TrimSpace(dedent(body))}
	if cur, ok := ex.Snippets[name]; ok {
		if strings.TrimSpace(cur) != sn.Body {
			p.skip(where, "a different snippet %q already exists; the existing one is kept", name)
		}
		return
	}
	if err := sn.Validate(); err != nil {
		p.skip(where, "%v", err)
		return
	}
	p.Snippets = append(p.Snippets, sn)
}

func dedent(s string) string { return caddycfg.Dedent(s) }

// ---------- global options ----------

func (p *Plan) global(body string) {
	items, err := caddycfg.SplitItems(body)
	if err != nil {
		p.note("global", "global options were not imported: %v", err)
		return
	}
	o := &p.Server
	set := func(name string) { p.ServerSet = append(p.ServerSet, name) }
	for _, it := range items {
		f := it.Fields()
		if len(f) == 0 {
			continue
		}
		name, args := f[0], f[1:]
		one := func(dst *string) {
			if len(args) == 1 && !it.HasBlock {
				*dst = unquote(args[0])
				set(name)
			} else {
				p.note("global", "%s: expected one value; not imported", name)
			}
		}
		switch name {
		case "debug":
			o.Debug = true
			set(name)
		case "grace_period":
			one(&o.GracePeriod)
		case "shutdown_delay":
			one(&o.ShutdownDelay)
		case "storage_clean_interval":
			one(&o.StorageCleanInterval)
		case "renew_interval":
			one(&o.RenewInterval)
		case "ocsp_interval":
			one(&o.OCSPInterval)
		case "renewal_window_ratio":
			one(&o.RenewalWindowRatio)
		case "default_sni":
			one(&o.DefaultSNI)
		case "fallback_sni":
			one(&o.FallbackSNI)
		case "key_type":
			one(&o.KeyType)
		case "cert_lifetime":
			one(&o.CertLifetime)
		case "auto_https":
			one(&o.AutoHTTPS)
		case "ocsp_stapling":
			if len(args) == 1 && args[0] == "off" {
				o.OCSPStaplingOff = true
				set(name)
			}
		case "default_bind":
			o.DefaultBind = args
			set(name)
		case "tls_resolvers":
			o.TLSResolvers = args
			set(name)
		case "order":
			o.Order = append(o.Order, strings.Join(args, " "))
			set(name)
		case "metrics":
			o.Metrics = true
			for _, l := range strings.Split(it.Body, "\n") {
				switch strings.TrimSpace(l) {
				case "per_host":
					o.MetricsPerHost = true
				case "observe_catchall_hosts":
					o.MetricsCatchall = true
				case "otlp":
					o.MetricsOTLP = true
				case "":
				default:
					p.note("global", "metrics: %q not imported", strings.TrimSpace(l))
				}
			}
			set(name)
		case "email":
			if len(args) == 1 {
				p.ACMEEmail = unquote(args[0])
				set(name)
			}
		case "local_certs":
			p.LocalCert = true
			set(name)
		case "admin", "persist_config", "storage":
			p.note("global", "%s is managed by the panel and was not imported", name)
		default:
			p.note("global", "%s was not imported; set it on the Server page", strings.TrimSpace(it.Head))
		}
	}
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '`' && s[len(s)-1] == '`') {
		return s[1 : len(s)-1]
	}
	return s
}

// ---------- sites ----------

func (p *Plan) site(it caddycfg.Item, ex Existing, seen map[string]string) {
	where := it.Head
	s := model.Site{ID: uuid.NewString(), Enabled: true}
	plainHTTP := -1
	for _, a := range strings.FieldsFunc(it.Head, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		host, http, err := address(a)
		if err != nil {
			p.skip(where, "%v", err)
			return
		}
		h := 0
		if http {
			h = 1
		}
		if plainHTTP >= 0 && plainHTTP != h {
			p.skip(where, "mixes http:// and https:// addresses; split it into two sites")
			return
		}
		plainHTTP = h
		if owner := ex.HostOwner(host); owner != "" {
			p.skip(where, "%s is already used by site %s", host, owner)
			return
		}
		if other, ok := seen[host]; ok {
			p.skip(where, "%s is also defined by %s", host, other)
			return
		}
		s.Hosts = append(s.Hosts, host)
	}
	for _, h := range s.Hosts {
		seen[h] = where
	}
	if len(s.Hosts) == 0 {
		p.skip(where, "no host names")
		return
	}
	s.Name = s.Hosts[0]
	if plainHTTP == 1 {
		s.TLSMode = model.TLSNone
	}
	items, err := caddycfg.SplitItems(it.Body)
	if err != nil {
		p.skip(where, "%v", err)
		return
	}
	var rest []caddycfg.Item
	var proxies []int
	terminalLater := false
	for _, d := range items {
		f := d.Fields()
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "tls":
			p.siteTLS(where, &s, d)
			continue
		case "log":
			s.Opts.Log.Enabled = true
			if d.HasBlock || len(f) > 1 {
				p.note(where, "access log enabled with the panel's file and JSON format; output/format settings were not imported (Logs tab)")
			}
			continue
		case "bind":
			p.note(where, "bind was not imported; use default_bind on the Server page")
			continue
		case "reverse_proxy":
			proxies = append(proxies, len(rest))
		case "file_server", "php_fastcgi":
			terminalLater = true
		}
		rest = append(rest, d)
	}
	// One plain "reverse_proxy upstreams..." with no matcher and nothing that
	// Caddy runs after it becomes the site's structured upstreams.
	if len(proxies) == 1 && !terminalLater {
		d := rest[proxies[0]]
		if ups, ok := simpleUpstreams(d); ok {
			s.Upstreams = ups
			rest = append(rest[:proxies[0]], rest[proxies[0]+1:]...)
		}
	}
	var extra []string
	for _, d := range rest {
		extra = append(extra, dedent(d.Text()))
	}
	s.Opts.Extra = strings.Join(extra, "\n")
	if len(s.Upstreams) == 0 && strings.TrimSpace(s.Opts.Extra) == "" {
		p.skip(where, "the site has no directives that answer requests")
		return
	}
	if s.Opts.Extra != "" {
		p.note(where, "%d directive(s) kept in the site's Caddyfile fragment (Advanced tab)", len(rest))
	}
	if err := s.Validate(); err != nil {
		p.skip(where, "%v", err)
		return
	}
	p.Sites = append(p.Sites, s)
}

func (p *Plan) siteTLS(where string, s *model.Site, d caddycfg.Item) {
	f := d.Fields()
	switch {
	case len(f) == 2 && f[1] == "internal" && !d.HasBlock:
		s.TLSMode = model.TLSInternal
	case len(f) == 2 && strings.Contains(f[1], "@") && !d.HasBlock:
		s.TLSMode = model.TLSPublicACME
		if p.ACMEEmail == "" {
			p.ACMEEmail = unquote(f[1])
		}
	case len(f) == 3:
		p.note(where, "certificate files are not imported; upload them on the Certificates page and pick them on the TLS tab")
	default:
		p.note(where, "tls options were not imported; the site uses the default TLS mode (TLS tab)")
	}
}

// address parses a site address into a host name.
func address(a string) (host string, plainHTTP bool, err error) {
	switch {
	case strings.HasPrefix(a, "http://"):
		plainHTTP, a = true, strings.TrimPrefix(a, "http://")
	case strings.HasPrefix(a, "https://"):
		a = strings.TrimPrefix(a, "https://")
	}
	if strings.ContainsAny(a, "/{") {
		return "", false, fmt.Errorf("address %q has a path or placeholder; the panel serves whole hosts", a)
	}
	if h, port, e := net.SplitHostPort(a); e == nil {
		if !(port == "80" && plainHTTP) && !(port == "443" && !plainHTTP) {
			if port == "80" {
				plainHTTP = true
			} else if port != "443" {
				return "", false, fmt.Errorf("address %q uses port %s; the panel serves sites on the standard ports only", a, port)
			}
		}
		a = h
	}
	if a == "" {
		return "", false, fmt.Errorf("address without a host name (catch-all) is not supported")
	}
	a = strings.ToLower(a)
	if err := model.ValidHost(a); err != nil {
		return "", false, err
	}
	return a, plainHTTP, nil
}

// simpleUpstreams accepts "reverse_proxy a:80 b:80" (no matcher, no block).
func simpleUpstreams(d caddycfg.Item) ([]model.Upstream, bool) {
	f := d.Fields()
	if d.HasBlock || len(f) < 2 {
		return nil, false
	}
	var out []model.Upstream
	for _, u := range f[1:] {
		scheme := model.SchemeHTTP
		switch {
		case strings.HasPrefix(u, "https://"):
			scheme, u = model.SchemeHTTPS, strings.TrimPrefix(u, "https://")
		case strings.HasPrefix(u, "h2c://"):
			scheme, u = model.SchemeH2C, strings.TrimPrefix(u, "h2c://")
		case strings.HasPrefix(u, "http://"):
			u = strings.TrimPrefix(u, "http://")
		}
		if _, _, err := net.SplitHostPort(u); err != nil {
			if strings.HasPrefix(u, ":") {
				return nil, false
			}
			if scheme == model.SchemeHTTPS {
				u += ":443"
			} else {
				u += ":80"
			}
		}
		if model.ValidDial(u) != nil {
			return nil, false // matcher, placeholder or unix socket
		}
		if len(out) > 0 && out[0].Scheme != scheme {
			return nil, false
		}
		out = append(out, model.Upstream{Dial: u, Scheme: scheme})
	}
	return out, true
}
