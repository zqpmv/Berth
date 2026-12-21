package obs

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Lines as Caddy 2.11.9 writes them.
const accessLine = `{"level":"error","ts":1797796957.8138406,"logger":"http.log.access.acc","msg":"handled request","request":{"remote_ip":"::1","remote_port":"57418","client_ip":"192.168.1.5","proto":"HTTP/2.0","method":"GET","host":"localhost:18443","uri":"/x?token=1","headers":{"User-Agent":["curl/8.18.0"],"Accept":["*/*"]}},"bytes_read":0,"user_id":"alice","duration":0.000646,"size":12,"status":502,"resp_headers":{"Server":["Caddy"]}}`
const obtainedLine = `{"level":"info","ts":1797796955.8466275,"logger":"tls.obtain","msg":"certificate obtained successfully","identifier":"localhost","issuer":"local"}`

func TestParse(t *testing.T) {
	e := Parse([]byte(accessLine))
	if !e.IsAccess() || e.Status != 502 || e.Host != "localhost:18443" || e.IP() != "192.168.1.5" ||
		e.UserID != "alice" || e.UA != "curl/8.18.0" || e.Path() != "/x" || e.TS.Year() < 2026 {
		t.Fatalf("%+v", e)
	}
	if r := Parse([]byte("2026/12/20 INFO console line")); r.Raw == "" {
		t.Fatal("console line lost")
	}
	ev := CertEvents([]Entry{Parse([]byte(obtainedLine))})
	if len(ev) != 1 || ev[0].Kind != "obtained" || ev[0].Identifier != "localhost" || ev[0].Issuer != "local" {
		t.Fatalf("%+v", ev)
	}
}

func TestFilter(t *testing.T) {
	e := Parse([]byte(accessLine))
	for _, f := range []Filter{{Status: "5xx"}, {Status: "err"}, {Status: "502"}, {IP: "192.168."}, {IP: "192.168.0.0/16"},
		{Host: "LOCALHOST"}, {Q: "token"}} {
		if !f.Match(e) {
			t.Errorf("%+v should match", f)
		}
	}
	for _, f := range []Filter{{Status: "2xx"}, {Status: "404"}, {IP: "10."}, {IP: "10.0.0.0/8"}, {Host: "other"}, {Q: "nope"}} {
		if f.Match(e) {
			t.Errorf("%+v should not match", f)
		}
	}
	warn := Entry{Level: "warn", Msg: "x"}
	if (Filter{Level: "error"}).Match(warn) || !(Filter{Level: "info"}).Match(warn) {
		t.Error("level filter")
	}
}

func TestTailFollowRotate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	var lines string
	for i := 0; i < 50; i++ {
		lines += fmt.Sprintf(`{"level":"info","ts":%d,"logger":"http.log.access.x","msg":"handled request","request":{"uri":"/%d","host":"a"},"status":%d}`+"\n", 1797796000+i, i, 200+(i%2)*300)
	}
	os.WriteFile(p, []byte(lines), 0o600)
	got, off, err := Tail(p, 1<<20, 5, Filter{Status: "5xx"})
	if err != nil || len(got) != 5 || got[0].URI != "/49" || off != int64(len(lines)) {
		t.Fatalf("tail: %v %d %+v", err, off, got)
	}
	// Small window: the partial first line is dropped, never misparsed.
	got, _, _ = Tail(p, 300, 100, Filter{})
	for _, e := range got {
		if e.Raw != "" {
			t.Fatalf("partial line parsed: %q", e.Raw)
		}
	}
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"level":"info","logger":"http.log.access.x","msg":"handled request","request":{"uri":"/new"},"status":200}` + "\n" + `{"partial`)
	f.Close()
	got, off2, _ := Follow(p, off, Filter{})
	if len(got) != 1 || got[0].URI != "/new" {
		t.Fatalf("follow: %+v", got)
	}
	// Rotation: the file is replaced by a shorter one.
	os.WriteFile(p, []byte(`{"level":"info","logger":"http.log.access.x","msg":"handled request","request":{"uri":"/after"},"status":200}`+"\n"), 0o600)
	got, _, _ = Follow(p, off2, Filter{})
	if len(got) != 1 || got[0].URI != "/after" {
		t.Fatalf("after rotation: %+v", got)
	}
}

const prom = `# HELP caddy_http_requests_total Counter of HTTP(S) requests made.
caddy_http_requests_total{handler="subroute",host="app.home.lan:443",server="https"} 10
caddy_http_requests_total{handler="reverse_proxy",host="app.home.lan:443",server="https"} 9
caddy_http_requests_total{handler="subroute",host="b.home.lan",server="https"} 2
caddy_http_request_errors_total{handler="subroute",host="app.home.lan:443",server="https"} 1
caddy_http_request_duration_seconds_count{code="200",handler="subroute",host="app.home.lan:443",method="GET",server="https"} 8
caddy_http_request_duration_seconds_count{code="502",handler="subroute",host="app.home.lan:443",method="GET",server="https"} 2
caddy_http_request_duration_seconds_sum{code="200",handler="subroute",host="app.home.lan:443",method="GET",server="https"} 0.5
caddy_http_request_duration_seconds_sum{code="502",handler="subroute",host="app.home.lan:443",method="GET",server="https"} 0.5
caddy_reverse_proxy_upstreams_healthy{upstream="app:80"} 1
caddy_reverse_proxy_upstreams_healthy{upstream="down:80"} 0
weird_metric{a="x\"y}",b="2"} 3 1700000000
`

func TestSummarize(t *testing.T) {
	ss := ParseProm([]byte(prom))
	if ss[len(ss)-1].Labels["a"] != `x"y}` || ss[len(ss)-1].Value != 3 {
		t.Fatalf("labels: %+v", ss[len(ss)-1])
	}
	t0 := time.Unix(1000, 0)
	prev := Summarize(ss, t0, nil)
	if !prev.PerHost || !prev.HTTPOn || len(prev.Hosts) != 2 || prev.Hosts[0].Host != "app.home.lan" || prev.Hosts[0].Requests != 10 {
		t.Fatalf("%+v", prev)
	}
	h := prev.Hosts[0]
	if h.Codes[2] != 8 || h.Codes[5] != 2 || h.Errors != 1 || h.AvgMS() != 100 {
		t.Fatalf("%+v", h)
	}
	if len(prev.Upstreams) != 2 || prev.Upstreams[0].Healthy != true || prev.Upstreams[1].Healthy {
		t.Fatalf("%+v", prev.Upstreams)
	}
	ss2 := ParseProm([]byte(`caddy_http_requests_total{handler="subroute",host="app.home.lan:443",server="https"} 30`))
	now := Summarize(ss2, t0.Add(10*time.Second), &prev)
	if now.Hosts[0].Rate != 2 || now.Rate != 2 {
		t.Fatalf("rate: %+v", now.Hosts[0])
	}
}
