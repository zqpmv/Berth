package autopub

import (
	"testing"

	"github.com/caddy-panel/caddy-panel/internal/discovery"
	"github.com/caddy-panel/caddy-panel/internal/model"
)

func TestWanted(t *testing.T) {
	c := discovery.Container{Name: "grafana-1", Service: "grafana", State: "running",
		Labels: map[string]string{discovery.LabelEnable: "true"},
		Ports:  []discovery.Port{{Port: 3000, Sources: []string{discovery.SrcExpose}}}}
	s, err := Wanted(c, "home.lan")
	if err != nil {
		t.Fatal(err)
	}
	if s.Hosts[0] != "grafana.home.lan" || s.Upstreams[0].Dial != "grafana-1:3000" || !s.LANOnly || !s.FromLabels || s.TLSMode != "" {
		t.Fatalf("%+v", s)
	}

	c.Labels[discovery.LabelHost] = "dash.example.com"
	c.Labels[discovery.LabelTLS] = "public_acme"
	c.Labels[discovery.LabelLANOnly] = "false"
	c.Labels[discovery.LabelScheme] = "https"
	s, err = Wanted(c, "")
	if err != nil {
		t.Fatal(err)
	}
	if s.Hosts[0] != "dash.example.com" || s.TLSMode != model.TLSPublicACME || s.LANOnly || s.Upstreams[0].Scheme != model.SchemeHTTPS {
		t.Fatalf("%+v", s)
	}

	c.Labels[discovery.LabelTLS] = "letsencrypt"
	if _, err := Wanted(c, ""); err == nil {
		t.Fatal("bad tls label accepted")
	}
	delete(c.Labels, discovery.LabelHost)
	c.Labels[discovery.LabelTLS] = ""
	if _, err := Wanted(c, ""); err == nil {
		t.Fatal("no base domain and no host label accepted")
	}
	c.Ports = nil
	if _, err := Wanted(c, "home.lan"); err == nil {
		t.Fatal("container without ports accepted")
	}
}
