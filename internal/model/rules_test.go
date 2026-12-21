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
