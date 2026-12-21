package autopub

import (
	"strings"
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

func labelled(name, service string, labels map[string]string) discovery.Container {
	l := map[string]string{discovery.LabelEnable: "true"}
	for k, v := range labels {
		l[k] = v
	}
	return discovery.Container{Name: name, Service: service, State: "running", Labels: l,
		Ports: []discovery.Port{{Port: 8080, Sources: []string{discovery.SrcExpose}}}}
}

// Two containers asking for one host (a scaled compose service), or a
// container asking for a host the panel serves itself, used to make the
// whole pass fail in Build, every minute, so nothing was published at all.
func TestPlanHostConflicts(t *testing.T) {
	list := []discovery.Container{
		labelled("web-2", "web", nil), // same compose service → same host as web-1
		labelled("web-1", "web", nil),
		labelled("grafana-1", "grafana", nil),
		labelled("sneaky-1", "sneaky", map[string]string{discovery.LabelHost: "panel.home.lan"}),
		labelled("acme-1", "acme", map[string]string{discovery.LabelHost: "acme.home.lan"}),
		labelled("wiki-1", "wiki", map[string]string{discovery.LabelHost: "docs.home.lan"}), // host of a hand-made site
	}
	sites := []model.Site{{ID: "s1", Name: "docs", Hosts: []string{"docs.home.lan"}, Enabled: true}}
	reserved := map[string]string{"panel.home.lan": "the panel", "acme.home.lan": "the ACME server"}

	changes, skipped := plan(list, sites, "home.lan", reserved)
	got := map[string]string{}
	for _, c := range changes {
		if c.kind != created {
			t.Fatalf("unexpected change %+v", c)
		}
		got[c.site.Hosts[0]] = c.site.ContainerName
	}
	if len(got) != 2 || got["web.home.lan"] != "web-1" || got["grafana.home.lan"] != "grafana-1" {
		t.Fatalf("published %v, want web.home.lan → web-1 and grafana.home.lan → grafana-1", got)
	}
	// Every host appears once: the batch can no longer be rejected as a whole.
	seen := map[string]bool{}
	for _, c := range changes {
		for _, h := range c.site.Hosts {
			if seen[h] || reserved[h] != "" {
				t.Fatalf("host %s published twice or reserved", h)
			}
			seen[h] = true
		}
	}
	want := map[string]string{"web-2": "container web-1", "sneaky-1": "the panel", "acme-1": "the ACME server", "wiki-1": "site docs"}
	if len(skipped) != len(want) {
		t.Fatalf("skipped %q", skipped)
	}
	for _, s := range skipped {
		name, reason, _ := strings.Cut(s, ": ")
		if w, ok := want[name]; !ok || !strings.Contains(reason, w) {
			t.Errorf("skipped %q, want %s to be skipped because of %q", s, name, w)
		}
	}
}

// Sites made from labels follow the container; a removed label pauses them.
func TestPlanUpdateAndPause(t *testing.T) {
	sites := []model.Site{
		{ID: "a", Name: "api-1", Hosts: []string{"api.home.lan"}, Enabled: false, FromLabels: true, ContainerName: "api-1",
			Upstreams: []model.Upstream{{Dial: "api-1:3000", Scheme: model.SchemeHTTP}}},
		{ID: "b", Name: "old-1", Hosts: []string{"old.home.lan"}, Enabled: true, FromLabels: true, ContainerName: "old-1",
			Upstreams: []model.Upstream{{Dial: "old-1:8080", Scheme: model.SchemeHTTP}}},
		{ID: "c", Name: "mine-1", Hosts: []string{"mine.home.lan"}, Enabled: false, ContainerName: "mine-1",
			Upstreams: []model.Upstream{{Dial: "mine-1:1", Scheme: model.SchemeHTTP}}},
	}
	unlabelled := labelled("old-1", "old", nil)
	delete(unlabelled.Labels, discovery.LabelEnable)
	list := []discovery.Container{labelled("api-1", "api", nil), unlabelled, labelled("mine-1", "mine", nil)}
	changes, skipped := plan(list, sites, "home.lan", nil)
	if len(skipped) != 0 || len(changes) != 2 {
		t.Fatalf("changes %+v skipped %q", changes, skipped)
	}
	for _, c := range changes {
		switch c.site.ID {
		case "a":
			if c.kind != updated || !c.site.Enabled || c.site.Upstreams[0].Dial != "api-1:8080" {
				t.Errorf("api-1: %+v", c)
			}
		case "b":
			if c.kind != paused || c.site.Enabled {
				t.Errorf("old-1: %+v", c)
			}
		default:
			t.Errorf("hand-made site touched: %+v", c)
		}
	}
	if sites[0].Upstreams[0].Dial != "api-1:3000" {
		t.Error("plan must not modify the sites it was given")
	}
}
