package importer

import (
	"strings"
	"testing"

	"github.com/caddy-panel/caddy-panel/internal/model"
)

const sample = `# my old Caddyfile
{
	email admin@example.com
	grace_period 10s
	order my_plugin before respond
	metrics {
		per_host
	}
	admin localhost:2019
	servers {
		protocols h1 h2
	}
}

(common) {
	encode zstd gzip
	header X-Frame-Options DENY
}

&(api) {
	respond "named" 200
}

grafana.home.lan {
	tls internal
	import common
	reverse_proxy grafana:3000
}

http://printer.home.lan, scanner.home.lan:80 {
	reverse_proxy https://printer:443
}

files.home.lan {
	root * /srv/files
	file_server browse
	reverse_proxy /api/* api:8080
	log {
		output file /var/log/old.log
	}
}

blog.example.com {
	tls admin@example.com
	@static path /static/*
	handle @static {
		respond "static {path}"
	}
	reverse_proxy blog:2368
}

taken.home.lan {
	reverse_proxy x:1
}

weird.home.lan:8443 {
	respond hi
}

empty.home.lan {
	tls internal
}
`

func TestParse(t *testing.T) {
	p, err := Parse(sample, Existing{
		HostOwner: func(h string) string {
			if h == "taken.home.lan" {
				return "old"
			}
			return ""
		},
		Snippets: map[string]string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.ACMEEmail != "admin@example.com" || p.Server.GracePeriod != "10s" || !p.Server.MetricsPerHost ||
		len(p.Server.Order) != 1 || p.Server.Order[0] != "my_plugin before respond" {
		t.Fatalf("global: %+v %+v", p.Server, p)
	}
	if len(p.Snippets) != 2 || p.Snippets[0].ID != "common" || p.Snippets[1].Kind != model.SnippetRoute ||
		!strings.HasPrefix(p.Snippets[0].Body, "encode zstd gzip\nheader") {
		t.Fatalf("snippets: %+v", p.Snippets)
	}
	by := map[string]model.Site{}
	for _, s := range p.Sites {
		by[s.Hosts[0]] = s
	}
	g := by["grafana.home.lan"]
	if g.TLSMode != model.TLSInternal || len(g.Upstreams) != 1 || g.Upstreams[0].Dial != "grafana:3000" || strings.TrimSpace(g.Opts.Extra) != "import common" {
		t.Fatalf("grafana: %+v", g)
	}
	pr := by["printer.home.lan"]
	if pr.TLSMode != model.TLSNone || len(pr.Hosts) != 2 || pr.Upstreams[0].Scheme != model.SchemeHTTPS || pr.Upstreams[0].Dial != "printer:443" {
		t.Fatalf("printer: %+v", pr)
	}
	f := by["files.home.lan"]
	if len(f.Upstreams) != 0 || !strings.Contains(f.Opts.Extra, "file_server browse") || !strings.Contains(f.Opts.Extra, "reverse_proxy /api/* api:8080") || !f.Opts.Log.Enabled {
		t.Fatalf("files: %+v", f)
	}
	b := by["blog.example.com"]
	if b.TLSMode != model.TLSPublicACME || b.Upstreams[0].Dial != "blog:2368" || !strings.Contains(b.Opts.Extra, "handle @static {\n\trespond \"static {path}\"\n}") {
		t.Fatalf("blog: %+v\n%s", b, b.Opts.Extra)
	}
	for _, h := range []string{"taken.home.lan", "weird.home.lan", "empty.home.lan"} {
		if _, ok := by[h]; ok {
			t.Errorf("%s should be skipped", h)
		}
	}
	text := ""
	for _, n := range p.Notes {
		text += n.Where + ": " + n.Text + "\n"
	}
	for _, want := range []string{"admin is managed", "servers was not imported", "already used by site old", "port 8443", "no directives", "output/format"} {
		if !strings.Contains(text, want) {
			t.Errorf("notes lack %q:\n%s", want, text)
		}
	}
}

func TestSingleSiteWithoutBraces(t *testing.T) {
	p, err := Parse("app.home.lan\nreverse_proxy app:80\n", Existing{HostOwner: func(string) string { return "" }})
	if err != nil || len(p.Sites) != 1 || p.Sites[0].Upstreams[0].Dial != "app:80" {
		t.Fatalf("%v %+v", err, p)
	}
}
