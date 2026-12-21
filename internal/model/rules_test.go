package model

import "testing"

func TestApplyTemplate(t *testing.T) {
	s := Site{Name: "My Blog", Hosts: []string{"blog.home.lan"}}
	for _, tpl := range SiteTemplates {
		if err := ApplyTemplate(&s, tpl); err != nil {
			t.Fatalf("%s: %v", tpl, err)
		}
	}
	if !s.LANOnly || !s.Opts.Headers.Security || s.Opts.Access.ForwardAuth == nil {
		t.Fatalf("options not set: %+v", s)
	}
	if len(s.Hosts) != 2 || s.Hosts[1] != "www.blog.home.lan" {
		t.Fatalf("www host: %v", s.Hosts)
	}
	ids := map[string]bool{}
	for _, r := range s.Opts.Rules {
		if ids[r.ID] {
			t.Fatalf("duplicate rule id %s", r.ID)
		}
		ids[r.ID] = true
		if r.Action == "file_server" && r.Root != "/srv/my-blog" {
			t.Fatalf("static root %q", r.Root)
		}
	}
	if err := s.Opts.Validate(); err != nil {
		t.Fatal(err)
	}
	if ApplyTemplate(&Site{Hosts: []string{"www.x.lan"}}, "www_redirect") == nil {
		t.Fatal("www_redirect needs an apex host")
	}
}

func TestSafePath(t *testing.T) {
	for _, p := range []string{"/srv", "/srv/site", "/var/www", "/srv/a/"} {
		if err := SafePath(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{"", "srv", "/", "/data", "/data/caddy", "/config/x", "/run/caddy/admin.sock", "/srv/../data", "/etc/passwd", "/proc/self"} {
		if SafePath(p) == nil {
			t.Errorf("%q must be refused", p)
		}
	}
}

func TestOptionsValidate(t *testing.T) {
	bad := []SiteOptions{
		{Proxy: ProxyOptions{LBPolicy: "fastest"}},
		{Proxy: ProxyOptions{LBPolicy: "header"}},
		{Proxy: ProxyOptions{HealthInterval: "often"}},
		{Proxy: ProxyOptions{HeaderUp: []HeaderOp{{Op: "set", Name: "Bad Name"}}}},
		{Rules: []Rule{{Group: "handle", Matcher: "nope", Action: "abort"}}},
		{Rules: []Rule{{Group: "handle_path", Action: "abort"}}},
		{Rules: []Rule{{Group: "handle", Action: "redir", To: "/x", Code: 200}}},
		{Rules: []Rule{{Group: "handle", Action: "uri", URIOp: "replace", URIArgs: "/a"}}},
		{Rules: []Rule{{Group: "handle", Action: "proxy", Upstreams: "unix//data/x.sock"}}},
		{Rules: []Rule{{Group: "handle", Conds: []Cond{{Type: "method", Value: "get"}}, Action: "abort"}}},
		{Matchers: []NamedMatcher{{Name: "A", Conds: []Cond{{Type: "path", Value: "/"}}}}},
		{ErrorPages: []ErrorPage{{Codes: "600", HTML: "x"}}},
		{Access: AccessOptions{AllowIPs: []string{"everyone"}}},
		{Headers: HeaderOptions{Encode: []string{"br"}}},
	}
	for i, o := range bad {
		if o.Validate() == nil {
			t.Errorf("case %d must be refused: %+v", i, o)
		}
	}
}

// Proxy and log options are written into Caddy's JSON without the fragment
// policy, so the model itself must refuse anything that would read Caddy's
// environment, its files or a stored secret.
func TestNoSecretRefsInPlainOptions(t *testing.T) {
	base := func() Site {
		return Site{Name: "app", Hosts: []string{"app.home.lan"}, TLSMode: TLSInherit,
			Upstreams: []Upstream{{Dial: "app:3000", Scheme: SchemeHTTP}}}
	}
	if err := func() error { s := base(); return s.Validate() }(); err != nil {
		t.Fatalf("plain site: %v", err)
	}
	ok := base()
	ok.Opts.Proxy.HeaderUp = []HeaderOp{{Op: "set", Name: "X-Real-IP", Value: "{remote_host}"}}
	ok.Opts.Proxy.HeaderDown = []HeaderOp{{Op: "set", Name: "X-Upstream", Value: "{http.reverse_proxy.upstream.hostport}"}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("ordinary placeholders must stay allowed: %v", err)
	}
	const blob = "0f0e0d0c-0000-4000-8000-000000000001"
	bad := map[string]func(s *Site){
		"header_down env": func(s *Site) {
			s.Opts.Proxy.HeaderDown = []HeaderOp{{Op: "set", Name: "X-Leak", Value: "{env.CLOUDFLARE_API_TOKEN}"}}
		},
		"header_down file": func(s *Site) {
			s.Opts.Proxy.HeaderDown = []HeaderOp{{Op: "add", Name: "X-Leak", Value: "{file./data/caddy/pki/authorities/local/root.key}"}}
		},
		"header_up env": func(s *Site) {
			s.Opts.Proxy.HeaderUp = []HeaderOp{{Op: "set", Name: "X-Leak", Value: "a {env.HOME} b"}}
		},
		"header_up secret": func(s *Site) {
			s.Opts.Proxy.HeaderUp = []HeaderOp{{Op: "set", Name: "X-Leak", Value: "cp-secret:" + blob}}
		},
		"health header":      func(s *Site) { s.Opts.Proxy.HealthHeaders = []KV{{Name: "X-Leak", Value: "{env.HOME}"}} },
		"health header name": func(s *Site) { s.Opts.Proxy.HealthHeaders = []KV{{Name: "{env.HOME}", Value: "1"}} },
		"health body":        func(s *Site) { s.Opts.Proxy.HealthBody = "{file./etc/passwd}" },
		"health uri":         func(s *Site) { s.Opts.Proxy.HealthURI = "/{env.HOME}" },
		"lb policy arg":      func(s *Site) { s.Opts.Proxy.LBPolicy, s.Opts.Proxy.LBPolicyArg = "header", "{env.HOME}" },
		"adapt-time env":     func(s *Site) { s.Opts.Proxy.HeaderUp = []HeaderOp{{Op: "set", Name: "X-Leak", Value: "{$HOME}"}} },
		"response header":    func(s *Site) { s.Opts.Headers.Response = []HeaderOp{{Op: "set", Name: "X-Leak", Value: "{env.HOME}"}} },
		"log filter value": func(s *Site) {
			s.Opts.Log.Filters = []LogFilter{{Field: "request>headers>X", Op: "replace", Value: "{env.HOME}"}}
		},
		"upstream sni":       func(s *Site) { s.Upstreams[0].TLSServerName = "{env.HOME}" },
		"basic_auth blob id": func(s *Site) { s.Opts.Access.BasicAuth = []BasicUser{{Name: "bob", HashBlob: "x }\nrespond hi"}} },
		"basic_auth blob ref": func(s *Site) {
			s.Opts.Access.BasicAuth = []BasicUser{{Name: "bob", HashBlob: blob + " cp-secret:" + blob}}
		},
	}
	for name, mutate := range bad {
		s := base()
		mutate(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
}
