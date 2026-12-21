package discovery

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLabelHints(t *testing.T) {
	p, sub, sch := LabelHints(map[string]string{LabelPort: "3000", LabelSubdomain: "grafana", LabelScheme: "https"})
	if p != 3000 || sub != "grafana" || sch != "https" {
		t.Fatalf("panel labels: %d %s %s", p, sub, sch)
	}
	p, sub, _ = LabelHints(map[string]string{LabelCDP: "whoami.example.com", LabelCDPReverse: "{{upstreams 8080}}"})
	if p != 8080 || sub != "whoami" {
		t.Fatalf("caddy-docker-proxy labels: %d %s", p, sub)
	}
}

func TestBestPortAndSubdomain(t *testing.T) {
	c := Container{Name: "My_App.1", Service: "", Ports: []Port{
		{Port: 5432, Protocol: ProtoTCP}, {Port: 9443, Protocol: ProtoHTTPS}, {Port: 8080, Protocol: ProtoHTTP},
	}}
	if p, ok := BestPort(c); !ok || p.Port != 8080 {
		t.Fatalf("best port = %+v", p)
	}
	if s := DefaultSubdomain(c); s != "my-app-1" {
		t.Fatalf("subdomain = %s", s)
	}
	c.Ports = []Port{{Port: 5432, Protocol: ProtoTCP}}
	if _, ok := BestPort(c); ok {
		t.Fatal("tcp-only port must not be offered")
	}
}

func TestParseProcNetTCP(t *testing.T) {
	raw := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   2: 0A000002:0050 0A000003:C350 01 00000000:00000000 00:00000000 00000000     0        0 1 1
   0: 00000000000000000000000000000000:1F40 00000000000000000000000000000000:0000 0A 0 0 0 0 0 0
`
	got := ParseProcNetTCP([]byte(raw))
	if len(got) != 2 || got[0] != 3000 || got[1] != 8000 {
		t.Fatalf("ports = %v", got)
	}
}

func TestDockerList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/containers/json":
			json.NewEncoder(w).Encode([]map[string]any{{
				"Id": "abc123", "Names": []string{"/grafana"}, "Image": "grafana/grafana", "State": "running",
				"Status": "Up 1 hour", "Labels": map[string]string{LabelComposeProject: "mon", LabelComposeService: "grafana"},
			}})
		case strings.HasPrefix(r.URL.Path, "/containers/abc123/json"):
			w.Write([]byte(`{"Config":{"ExposedPorts":{"3000/tcp":{},"53/udp":{}}},
				"HostConfig":{"PortBindings":{"3000/tcp":[{"HostIp":"","HostPort":"3001"}]}},
				"State":{"Health":{"Status":"healthy"}},
				"NetworkSettings":{"Networks":{"caddy":{"IPAddress":"172.20.0.5"}}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	d, _ := NewDocker(srv.URL, false)
	list, err := d.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c := list[0]
	if c.Name != "grafana" || c.Health != "healthy" || c.Project != "mon" || !c.InNetwork("caddy") {
		t.Fatalf("container = %+v", c)
	}
	if len(c.Ports) != 1 || c.Ports[0].Port != 3000 || c.Ports[0].HostPort != "3001" ||
		!c.Ports[0].HasSource(SrcExpose) || !c.Ports[0].HasSource(SrcPublished) {
		t.Fatalf("ports = %+v", c.Ports)
	}
}

func TestProber(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer h.Close()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer s.Close()
	p := NewProber()
	ctx := context.Background()
	if got := p.Probe(ctx, strings.TrimPrefix(h.URL, "http://")); got != ProtoHTTP {
		t.Errorf("http server detected as %q", got)
	}
	if got := p.Probe(ctx, strings.TrimPrefix(s.URL, "https://")); got != ProtoHTTPS {
		t.Errorf("https server detected as %q", got)
	}
	if got := p.Probe(ctx, "127.0.0.1:1"); got != ProtoClosed {
		t.Errorf("closed port detected as %q", got)
	}
}

func TestNormalizeLabels(t *testing.T) {
	l := map[string]string{"caddy-panel.enable": "true", "caddy-panel.port": "3000", "berth.port": "8080", "other": "x"}
	NormalizeLabels(l)
	if l[LabelEnable] != "true" || l[LabelPort] != "8080" || l["other"] != "x" {
		t.Fatalf("labels: %v", l)
	}
}
