package caddycfg

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/caddy-panel/caddy-panel/internal/model"
)

func caddyBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("CADDY_BIN")
	if bin == "" {
		t.Skip("CADDY_BIN not set")
	}
	return bin
}

// adaptCLI runs `caddy adapt` like the panel runs POST /adapt.
func adaptCLI(t *testing.T, bin, text string) ([]byte, error) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "Caddyfile")
	os.WriteFile(f, []byte(text), 0o644)
	cmd := exec.Command(bin, "adapt", "--config", f, "--adapter", "caddyfile")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, &adaptErr{stderr.String()}
	}
	return out, nil
}

type adaptErr struct{ msg string }

func (e *adaptErr) Error() string { return e.msg }

// compile mimics the panel: check the text, adapt, extract.
func compile(t *testing.T, bin string, s *model.Site, snippets []model.Snippet) error {
	t.Helper()
	frag := SiteFragment(*s, snippets)
	if frag == "" {
		s.Opts.Compiled = nil
		return nil
	}
	ids := map[string]bool{}
	for _, sn := range snippets {
		ids[sn.ID] = true
	}
	if err := CheckFragmentText(frag, ids); err != nil {
		return err
	}
	if err := CheckSecretRefs(frag, *s); err != nil {
		return err
	}
	if err := CheckBraces(s.Opts.Extra); err != nil {
		return err
	}
	out, err := adaptCLI(t, bin, frag)
	if err != nil {
		return err
	}
	c, err := ExtractFragment(out, frag)
	if err != nil {
		return err
	}
	s.Opts.Compiled = c
	return nil
}

func validate(t *testing.T, bin string, cfg []byte) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "a.sock")
	raw := strings.ReplaceAll(string(cfg), "unix//run/caddy/admin.sock|0660", "unix/"+sock+"|0660")
	tmp := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(tmp, []byte(raw), 0o644)
	cmd := exec.Command(bin, "validate", "--config", tmp)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "XDG_CONFIG_HOME="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("caddy validate: %v\n%s\n--- config ---\n%s", err, out, raw)
	}
}

func handlerOf(t *testing.T, adapted []byte) any {
	t.Helper()
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Handle []struct {
							Routes []struct {
								Handle []any `json:"handle"`
							} `json:"routes"`
						} `json:"handle"`
					} `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(adapted, &c); err != nil {
		t.Fatal(err)
	}
	for _, s := range c.Apps.HTTP.Servers {
		return s.Routes[0].Handle[0].Routes[0].Handle[0]
	}
	return nil
}

func TestProxyMatchesCaddyfile(t *testing.T) {
	bin := caddyBin(t)
	https := []model.Upstream{{Dial: "a:443", Scheme: model.SchemeHTTPS, TLSServerName: "app.local", InsecureSkipVerify: true},
		{Dial: "b:443", Scheme: model.SchemeHTTPS}}
	plain := []model.Upstream{{Dial: "a:80", Scheme: model.SchemeHTTP}, {Dial: "b:80", Scheme: model.SchemeHTTP}}
	cases := map[string]struct {
		ups []model.Upstream
		p   model.ProxyOptions
	}{
		"plain": {plain, model.ProxyOptions{}},
		"h2c":   {[]model.Upstream{{Dial: "g:50051", Scheme: model.SchemeH2C}}, model.ProxyOptions{}},
		"lb_health": {plain, model.ProxyOptions{LBPolicy: "round_robin", LBRetries: 2, LBTryDuration: "5s", LBTryInterval: "250ms",
			HealthURI: "/health", HealthPort: 8081, HealthInterval: "10s", HealthTimeout: "2s", HealthStatus: "2xx", HealthBody: "ok",
			HealthHeaders: []model.KV{{Name: "X-Check", Value: "yes"}},
			FailDuration:  "30s", MaxFails: 3, UnhealthyStatus: []int{500, 503}, UnhealthyLatency: "5s", UnhealthyRequestCount: 100}},
		"lb_header":   {plain, model.ProxyOptions{LBPolicy: "header", LBPolicyArg: "X-User"}},
		"lb_cookie":   {plain, model.ProxyOptions{LBPolicy: "cookie", LBPolicyArg: "sess"}},
		"lb_query":    {plain, model.ProxyOptions{LBPolicy: "query", LBPolicyArg: "user"}},
		"lb_weighted": {plain, model.ProxyOptions{LBPolicy: "weighted_round_robin", LBPolicyArg: "3 1"}},
		"lb_choose":   {plain, model.ProxyOptions{LBPolicy: "random_choose", LBPolicyArg: "2"}},
		"headers": {plain, model.ProxyOptions{
			HeaderUp:   []model.HeaderOp{{Op: "set", Name: "X-Real", Value: "{remote_host}"}, {Op: "add", Name: "X-Add", Value: "a b"}, {Op: "delete", Name: "X-Del"}},
			HeaderDown: []model.HeaderOp{{Op: "set", Name: "X-Down", Value: "1"}}, PassHost: true,
			TrustedProxies: []string{"private_ranges"}}},
		"transport_https": {https, model.ProxyOptions{DialTimeout: "3s", ResponseHeaderTimeout: "10s", ReadTimeout: "30s",
			WriteTimeout: "30s", KeepAlive: "2m", Versions: []string{"1.1", "2"}, NoCompression: true, TrustPoolPEM: "upstream-ca"}},
		"keepalive_off": {plain, model.ProxyOptions{KeepAlive: "off"}},
		"streaming": {plain, model.ProxyOptions{FlushInterval: "-1", BufferRequests: true, BufferResponses: true,
			MaxBufferSize: "1MB", StreamTimeout: "1h", StreamCloseDelay: "5m"}},
		"buffers_unlimited": {plain, model.ProxyOptions{BufferRequests: true}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cf := "http://x.invalid {\n" + proxyCaddyfile(tc.ups, tc.p, DefaultFilesDir, "\t") + "}\n"
			out, err := adaptCLI(t, bin, cf)
			if err != nil {
				t.Fatalf("adapt: %v\n%s", err, cf)
			}
			want := handlerOf(t, out)
			b, _ := json.Marshal(proxyHandler(tc.ups, tc.p, DefaultFilesDir))
			var got any
			json.Unmarshal(b, &got)
			if !reflect.DeepEqual(got, want) {
				wb, _ := json.MarshalIndent(want, "", " ")
				gb, _ := json.MarshalIndent(got, "", " ")
				t.Fatalf("JSON differs from Caddy's own adaptation\nCaddyfile:\n%s\n--- caddy ---\n%s\n--- panel ---\n%s", cf, wb, gb)
			}
		})
	}
}

// directiveSamples: one example per standard route-level directive (the
// remaining ones — bind, log, tls, acme_server, import, handle_errors — are
// site fields, panel pages or covered by other samples).
var directiveSamples = map[string]string{
	"abort":          "abort /forbidden",
	"basic_auth":     "basic_auth /admin/* {\n\tbob $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG\n}",
	"encode":         "encode zstd gzip",
	"error":          `error /err "boom" 500`,
	"file_server":    "root * /srv/www\nfile_server browse",
	"forward_auth":   "forward_auth authelia:9091 {\n\turi /api/authz/forward-auth\n\tcopy_headers Remote-User Remote-Groups\n}",
	"fs":             "fs default\nfile_server",
	"handle":         "handle /api/* {\n\trespond \"api\"\n}",
	"handle_errors":  "handle_errors 404 {\n\trespond \"not found\"\n}",
	"handle_path":    "handle_path /static/* {\n\troot * /srv/static\n\tfile_server\n}",
	"header":         `header Strict-Transport-Security "max-age=31536000"`,
	"intercept":      "intercept {\n\t@e status 404\n\thandle_response @e {\n\t\trespond \"intercepted\"\n\t}\n}",
	"invoke":         "invoke shared",
	"log_append":     "log_append upstream {http.reverse_proxy.upstream.hostport}",
	"log_skip":       "log_skip /health",
	"log_name":       "log_name custom",
	"log_level":      "log_level /debug DEBUG",
	"map":            "map {path} {my} {\n\t/a 1\n\tdefault 0\n}",
	"method":         "method /m POST",
	"metrics":        "metrics /metrics",
	"php_fastcgi":    "root * /srv/php\nphp_fastcgi php:9000",
	"push":           "push /p /style.css",
	"redir":          "redir /old /new 301",
	"request_body":   "request_body {\n\tmax_size 10MB\n}",
	"request_header": "request_header X-Req 1",
	"respond":        `respond /ping "pong" 200`,
	"reverse_proxy":  "reverse_proxy /api/* api:8080 {\n\thandle_response {\n\t\tcopy_response 200\n\t\tcopy_response_headers {\n\t\t\tinclude Content-Type\n\t\t}\n\t}\n}",
	"rewrite":        "rewrite /r /rr",
	"root":           "root * /srv/site",
	"route":          "route /route/* {\n\trespond \"route\"\n}",
	"timeouts":       "timeouts 10s",
	"tracing":        "tracing {\n\tspan s\n}",
	"try_files":      "try_files {path} /index.html",
	"uri":            "uri strip_prefix /x",
	"vars":           "vars foo bar",
}

func TestDirectiveCoverage(t *testing.T) {
	bin := caddyBin(t)
	snippets := []model.Snippet{
		{ID: "shared", Kind: model.SnippetRoute, Body: `respond "named route"`},
		{ID: "sec", Kind: model.SnippetImport, Body: "header X-Snippet {args[0]}"},
	}
	for name, sample := range directiveSamples {
		t.Run(name, func(t *testing.T) {
			s := site("app", "app.home.lan")
			s.Opts.Extra = sample
			if err := compile(t, bin, &s, snippets); err != nil {
				t.Fatalf("compile: %v\n%s", err, SiteFragment(s, snippets))
			}
			cfg, err := Build(model.Desired{Settings: model.DefaultSettings(), Sites: []model.Site{s}, Snippets: snippets})
			if err != nil {
				t.Fatal(err)
			}
			validate(t, bin, cfg)
		})
	}
}

// fullSite uses every form: rules with each action and matcher type, named
// matchers, headers, access, error pages, snippets.
func fullSite() model.Site {
	s := site("full", "full.home.lan")
	s.Opts = model.SiteOptions{
		Matchers: []model.NamedMatcher{{Name: "office", Conds: []model.Cond{
			{Type: "remote_ip", Value: "10.1.0.0/16"}, {Type: "method", Value: "GET HEAD"}}}},
		Rules: []model.Rule{
			{Group: "handle", Conds: []model.Cond{{Type: "path", Value: "/api/*"}}, Action: "proxy", Upstreams: "api:8080 api2:8080"},
			{Group: "handle_path", Conds: []model.Cond{{Type: "path", Value: "/static/*"}}, Action: "file_server", Root: "/srv/static", Browse: true},
			{Group: "handle", Conds: []model.Cond{{Type: "host", Value: "www.full.home.lan"}}, Action: "redir", To: "https://full.home.lan{uri}", Code: 308},
			{Group: "handle", Matcher: "office", Action: "respond", Body: "hello\n\"office\"", Code: 200},
			{Group: "route", Conds: []model.Cond{{Type: "header", Name: "X-Old", Value: "1"}}, Action: "rewrite", To: "/new{uri}"},
			{Group: "route", Conds: []model.Cond{{Type: "query", Name: "debug", Value: "1"}, {Type: "protocol", Value: "https"}}, Action: "uri", URIOp: "replace", URIArgs: "/a /b"},
			{Group: "handle", Conds: []model.Cond{{Type: "path_regexp", Value: `^/v[0-9]+/`}}, Action: "error", Body: "gone", Code: 410},
			{Group: "handle", Conds: []model.Cond{{Type: "header_regexp", Name: "User-Agent", Value: "(?i)bot"}}, Action: "abort"},
			{Group: "handle", Conds: []model.Cond{{Type: "expression", Value: `{method} == "PUT"`}}, Action: "respond", Body: "no", Code: 405},
			{Group: "handle", Conds: []model.Cond{{Type: "client_ip", Value: "192.168.0.0/16", Not: true}, {Type: "path", Value: "/php/*"}}, Action: "php", Root: "/srv/php", Upstreams: "php:9000"},
			{Group: "handle", Conds: []model.Cond{{Type: "file", Value: "{path} /index.html"}}, Action: "file_server", Root: "/srv/spa", SPA: true},
			{Group: "handle", Conds: []model.Cond{{Type: "path", Value: "/raw"}}, Action: "caddyfile", Raw: "header X-Raw 1\nrespond \"raw\""},
			{Group: "handle", Disabled: true, Action: "abort"},
		},
		Headers: model.HeaderOptions{Security: true, CSP: "default-src 'self'", Response: []model.HeaderOp{{Op: "add", Name: "X-A", Value: "1"}},
			Request: []model.HeaderOp{{Op: "delete", Name: "X-Forwarded-User"}}, Encode: []string{"zstd", "gzip"}, EncodeMinimum: "1KB", RequestMaxSize: "10MB"},
		Access: model.AccessOptions{BasicAuth: []model.BasicUser{{Name: "bob", HashBlob: "0f0e0d0c-0000-4000-8000-000000000001"}}, BasicRealm: "Home",
			AllowIPs: []string{"private_ranges", "100.64.0.0/10"}},
		ErrorPages: []model.ErrorPage{{Codes: "404", HTML: "<h1>Not here</h1>\n<p>{err.status_code}</p>"}, {Codes: "5xx", HTML: "<h1>Down</h1>"}},
		Snippets:   []model.SnippetUse{{ID: "sec", Args: []string{"on"}}},
		Extra:      "invoke shared",
		Proxy:      model.ProxyOptions{LBPolicy: "least_conn", HealthURI: "/healthz"},
	}
	s.Upstreams = append(s.Upstreams, model.Upstream{Dial: "full2:3000", Scheme: model.SchemeHTTP})
	return s
}

func TestFullSiteCompiles(t *testing.T) {
	bin := caddyBin(t)
	snippets := []model.Snippet{
		{ID: "shared", Kind: model.SnippetRoute, Body: `respond "named route"`},
		{ID: "sec", Kind: model.SnippetImport, Body: "header X-Snippet {args[0]}"},
	}
	s := fullSite()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := compile(t, bin, &s, snippets); err != nil {
		t.Fatalf("%v\n%s", err, SiteFragment(s, snippets))
	}
	secrets := map[string]string{"0f0e0d0c-0000-4000-8000-000000000001": "$2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG"}
	d := model.Desired{Settings: model.DefaultSettings(), Sites: []model.Site{s}, Snippets: snippets, Secrets: secrets}
	cfg, err := Build(d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfg), "cp-secret:") || !strings.Contains(string(cfg), "$2a$14$Zkx19") {
		t.Fatal("secret not substituted")
	}
	for _, want := range []string{`"named_routes"`, `"Strict-Transport-Security"`, `"least_conn"`, `"100.64.0.0/10"`, `Not here`} {
		if !strings.Contains(string(cfg), want) {
			t.Fatalf("config lacks %s", want)
		}
	}
	validate(t, bin, cfg)

	// Missing secret → clear error; stale compile → clear error.
	d.Secrets = nil
	if _, err := Build(d); err == nil || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("missing secret: %v", err)
	}
	d.Secrets = secrets
	d.Snippets[1].Body = "header X-Snippet changed"
	if _, err := Build(d); err == nil || !strings.Contains(err.Error(), "save it again") {
		t.Fatalf("stale compile should be refused: %v", err)
	}
}

func TestForwardAuthPresets(t *testing.T) {
	bin := caddyBin(t)
	for name, fa := range model.ForwardAuthPresets {
		t.Run(name, func(t *testing.T) {
			s := site("app", "app.home.lan")
			fa := fa
			s.Opts.Access.ForwardAuth = &fa
			if err := s.Validate(); err != nil {
				t.Fatal(err)
			}
			if err := compile(t, bin, &s, nil); err != nil {
				t.Fatalf("%v\n%s", err, SiteFragment(s, nil))
			}
			cfg, err := Build(model.Desired{Settings: model.DefaultSettings(), Sites: []model.Site{s}})
			if err != nil {
				t.Fatal(err)
			}
			validate(t, bin, cfg)
		})
	}
}

func TestFragmentPolicy(t *testing.T) {
	bin := caddyBin(t)
	snippets := []model.Snippet{{ID: "ok", Kind: model.SnippetImport, Body: "header X-Ok 1"},
		{ID: "join", Kind: model.SnippetImport, Body: "respond {args[0]}{args[1]}"}}
	bad := map[string]string{
		// Templates read the environment and files at request time.
		"templates":           "templates",
		"templates in route":  "route /t/* {\n\ttemplates\n\trespond `{{placeholder \"file./data/caddy/pki/authorities/local/root.key\"}}`\n}",
		"templates env":       "templates /t/*\nrespond /t/* `{{env \"HOME\"}}`",
		"browse template":     "root * /srv\nfile_server {\n\tbrowse /srv/listing.html\n}",
		"placeholder by args": "import join \"{en\" \"v.HOME}\"",
		// Stored secrets may only be referenced by the panel's own basic_auth lines.
		"secret ref":           "respond \"x cp-secret:0f0e0d0c-0000-4000-8000-000000000001\"",
		"secret ref in header": "header X-Leak cp-secret:0f0e0d0c-0000-4000-8000-000000000001",
		"admin socket":         "reverse_proxy unix//run/caddy/admin.sock",
		"data dir":             "root * /data/caddy/pki\nfile_server",
		"etc via handle":       "handle /x {\n\troot * /etc\n\tfile_server\n}",
		"file placeholder":     "respond {file./data/caddy/pki/authorities/local/root.key}",
		"env placeholder":      "respond {env.HOME}",
		"adapt env":            "respond {$HOME}",
		"import file":          "import /etc/passwd",
		"acme server":          "acme_server",
		"bind":                 "bind 0.0.0.0",
		"log":                  "log",
		"tls":                  "tls internal",
		"escape block":         "}\nhttp://evil.example {\n\trespond hi",
		"dynamic root":         "root * {query.dir}\nfile_server",
	}
	for name, extra := range bad {
		t.Run(name, func(t *testing.T) {
			s := site("x", "x.home.lan")
			s.Opts.Extra = extra
			if err := compile(t, bin, &s, snippets); err == nil {
				t.Fatalf("%q must be refused", extra)
			} else {
				t.Logf("refused: %v", err)
			}
		})
	}
	// Model-level checks catch form input before Caddy sees it.
	r := model.SiteOptions{Rules: []model.Rule{{Group: "handle", Action: "file_server", Root: "/data/caddy"}}}
	if r.Validate() == nil {
		t.Fatal("file_server root in /data must be refused")
	}
	r = model.SiteOptions{Rules: []model.Rule{{Group: "handle", Action: "proxy", Upstreams: "unix//run/caddy/admin.sock"}}}
	if r.Validate() == nil {
		t.Fatal("proxy to the admin socket must be refused")
	}
	r = model.SiteOptions{Rules: []model.Rule{{Group: "handle", Action: "file_server", Root: "/srv/../data"}}}
	if r.Validate() == nil {
		t.Fatal("path traversal must be refused")
	}
}

func TestCheckBraces(t *testing.T) {
	ok := []string{"", "header X {host}", "handle /a {\n\trespond \"}\"\n}", "respond <<H\n{ { }\nH 200",
		"# comment {\nrespond `{`", "map {path} {v} {\n\t/a 1\n}", "respond \"a\\\"}\""}
	for _, s := range ok {
		if err := CheckBraces(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	bad := []string{"handle {", "}", "}\nhttp://x {", "route {\n{\n}"}
	for _, s := range bad {
		if CheckBraces(s) == nil {
			t.Errorf("%q must be refused", s)
		}
	}
}

// A site's own basic_auth references pass; anything else referring to a
// stored secret is refused, also next to a legitimate reference.
func TestCheckSecretRefs(t *testing.T) {
	const own, other = "0f0e0d0c-0000-4000-8000-000000000001", "0f0e0d0c-0000-4000-8000-000000000002"
	s := site("app", "app.home.lan")
	s.Opts.Access.BasicAuth = []model.BasicUser{{Name: "bob", HashBlob: own}}
	if err := CheckSecretRefs(SiteFragment(s, nil), s); err != nil {
		t.Fatalf("own basic_auth reference refused: %v", err)
	}
	for name, extra := range map[string]string{
		"other secret":      `respond "x cp-secret:` + other + `"`,
		"own secret again":  `respond "x cp-secret:` + own + `"`,
		"malformed marker":  `respond "cp-secret:zz"`,
		"in a rule":         "",
		"in a snippet body": "import leak",
	} {
		c := s
		c.Opts.Extra = extra
		var snippets []model.Snippet
		switch name {
		case "in a rule":
			c.Opts.Rules = []model.Rule{{Group: "handle", Action: "respond", Body: "cp-secret:" + other}}
		case "in a snippet body":
			snippets = []model.Snippet{{ID: "leak", Kind: model.SnippetImport, Body: "respond cp-secret:" + other}}
		}
		if err := CheckSecretRefs(SiteFragment(c, snippets), c); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	// A site without basic_auth has no references at all.
	plain := site("p", "p.home.lan")
	plain.Opts.Extra = `respond "cp-secret:` + other + `"`
	if CheckSecretRefs(SiteFragment(plain, nil), plain) == nil {
		t.Error("reference in a site without basic_auth must be refused")
	}
}

// Build fills in only a site's own basic_auth hashes, only in its compiled
// handler: a reference to another site's secret that got into the stored
// handlers stays literal text and never becomes the secret.
func TestSecretsStayInTheirSite(t *testing.T) {
	const own, other = "0f0e0d0c-0000-4000-8000-000000000001", "0f0e0d0c-0000-4000-8000-000000000002"
	secrets := map[string]string{own: "OWN-HASH", other: "OTHER-SITE-HASH"}
	s := site("app", "app.home.lan")
	s.Opts.Access.BasicAuth = []model.BasicUser{{Name: "bob", HashBlob: own}}
	s.Opts.Compiled = &model.Compiled{
		Handler: json.RawMessage(`{"handler":"subroute","routes":[{"handle":[{"handler":"authentication","hash":"cp-secret:` + own +
			`"},{"handler":"static_response","body":"cp-secret:` + other + `"}]}]}`),
		Errors: json.RawMessage(`[{"handle":[{"handler":"static_response","body":"cp-secret:` + own + `"}]}]`),
	}
	got, err := withSecrets(s, secrets)
	if err != nil {
		t.Fatal(err)
	}
	h := string(got.Opts.Compiled.Handler)
	if !strings.Contains(h, `"hash":"OWN-HASH"`) {
		t.Fatalf("own hash not filled in: %s", h)
	}
	if strings.Contains(h, "OTHER-SITE-HASH") || !strings.Contains(h, "cp-secret:"+other) {
		t.Fatalf("another site's secret was substituted: %s", h)
	}
	if strings.Contains(string(got.Opts.Compiled.Errors), "OWN-HASH") {
		t.Fatal("secrets are substituted only in the handler")
	}
	if string(s.Opts.Compiled.Handler) == h {
		t.Fatal("the stored handlers must not be modified")
	}
	if _, err := withSecrets(s, map[string]string{other: "x"}); err == nil || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("missing own secret: %v", err)
	}

	// A site without basic_auth gets nothing substituted, whatever it holds;
	// the same goes for the rest of the generated config (proxy options).
	bare := site("bare", "bare.home.lan")
	bare.Opts.Compiled = &model.Compiled{Handler: json.RawMessage(`{"handler":"static_response","body":"cp-secret:` + other + `"}`)}
	got, err = withSecrets(bare, secrets)
	if err != nil || strings.Contains(string(got.Opts.Compiled.Handler), "OTHER-SITE-HASH") {
		t.Fatalf("site without basic_auth: %v %s", err, got.Opts.Compiled.Handler)
	}
}
