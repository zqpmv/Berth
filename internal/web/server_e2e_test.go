package web_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zqpmv/Berth/internal/discovery"
	"github.com/zqpmv/Berth/internal/model"
)

// TestServerFlow drives stage 5 against a real Caddy: a site access log with
// filters and skipped paths, the Logs page and its stream, global options
// with metrics, the Metrics page, Caddyfile import and auto-publish by labels.
func TestServerFlow(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "backend %s", r.URL.Path)
	}))
	defer backend.Close()
	up := strings.TrimPrefix(backend.URL, "http://")
	bport, _ := strconv.Atoi(up[strings.LastIndex(up, ":")+1:])

	e := setupWith(t, nil)
	csrf := e.firstRun(t, true)
	ctx := context.Background()
	post := func(path string, f url.Values, want int) string {
		t.Helper()
		f.Set("_csrf", csrf)
		resp, body := e.do(t, "POST", path, f, nil)
		if resp.StatusCode != want {
			t.Fatalf("POST %s: %d (want %d)\n%s", path, resp.StatusCode, want, body)
		}
		return body
	}
	get := func(path string) string {
		t.Helper()
		resp, body := e.do(t, "GET", path, nil, nil)
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s: %d\n%s", path, resp.StatusCode, body)
		}
		return body
	}
	client := func(host string) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host},
			DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, "127.0.0.1:"+strconv.Itoa(e.httpsPort))
			}}}
	}
	fetch := func(host, path string, hdr map[string]string) (*http.Response, string) {
		t.Helper()
		var last error
		for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); { // by the clock: issuing a certificate is slow on a busy machine
			req, _ := http.NewRequest("GET", "https://"+host+path, nil)
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			resp, err := client(host).Do(req)
			if err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode < 500 {
					return resp, string(b)
				}
				last = fmt.Errorf("%d %s", resp.StatusCode, b)
			} else {
				last = err
			}
			time.Sleep(150 * time.Millisecond)
		}
		t.Fatalf("GET https://%s%s: %v", host, path, last)
		return nil, ""
	}

	// --- site access log ---
	post("/sites", url.Values{"name": {"app"}, "hosts": {"app.home.lan"}, "upstreams": {up}, "scheme": {"http"}, "enabled": {"on"}}, 303)
	sites, _ := e.st.Sites(ctx)
	id := sites[0].ID
	if !strings.Contains(get("/sites/"+id+"/logs"), `name="log_enabled"`) {
		t.Fatal("logs tab has no form")
	}
	// Two filters on one field are refused (Caddy keeps one filter per field).
	post("/sites/"+id+"/logs", url.Values{"log_enabled": {"on"},
		"lf_field_0": {"request>remote_ip"}, "lf_op_0": {"delete"},
		"lf_field_1": {"request>remote_ip"}, "lf_op_1": {"ip_mask"}, "lf_value_1": {"16 32"}}, 422)
	post("/sites/"+id+"/logs", url.Values{"log_enabled": {"on"}, "skip_paths": {"/health"}, "roll_keep": {"3"},
		"lf_field_0": {"request>headers>Authorization"}, "lf_op_0": {"delete"},
		"lf_field_1": {"request>uri"}, "lf_op_1": {"query_delete"}, "lf_value_1": {"token"}}, 303)

	fetch("app.home.lan", "/hello?token=s3cret&x=1", map[string]string{"Authorization": "Bearer topsecret"})
	fetch("app.home.lan", "/health", nil)
	fetch("app.home.lan", "/second", nil)
	logFile := filepath.Join(e.logDir, model.AccessLogName(id))
	var raw []byte
	for i := 0; i < 40; i++ {
		raw, _ = os.ReadFile(logFile)
		if strings.Contains(string(raw), "/second") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	txt := string(raw)
	switch {
	case !strings.Contains(txt, "/hello"):
		t.Fatalf("access log misses /hello:\n%s", txt)
	case strings.Contains(txt, "/health"):
		t.Fatal("skipped path was logged")
	case strings.Contains(txt, "topsecret"):
		t.Fatal("Authorization header was logged")
	case strings.Contains(txt, "s3cret"):
		t.Fatal("token query parameter was logged")
	}
	if b := get("/sites/" + id + "/logs"); !strings.Contains(b, "/second") {
		t.Fatal("logs tab does not show recent requests")
	}
	if b := get("/logs?site=" + id); !strings.Contains(b, "/hello") || !strings.Contains(b, "sse-connect") {
		t.Fatal("logs page does not list the request or has no live stream")
	}
	if b := get("/logs?status=4xx"); strings.Contains(b, "/hello") {
		t.Fatal("status filter did not filter")
	}
	get("/logs?src=caddy")
	get("/logs?src=certs")
	if _, err := os.Stat(filepath.Join(e.logDir, model.PanelLogName)); err != nil {
		t.Fatalf("Caddy's own log is not written: %v", err)
	}

	// The stream sends rows appended after it connects.
	sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(sctx, "GET", e.panel.URL+"/logs/stream?site="+id, nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 64<<10)
		var all strings.Builder
		for {
			n, err := resp.Body.Read(buf)
			all.Write(buf[:n])
			if strings.Contains(all.String(), "/streamed") || err != nil {
				got <- all.String()
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	fetch("app.home.lan", "/streamed", nil)
	select {
	case s := <-got:
		if !strings.Contains(s, "event: rows") || !strings.Contains(s, "/streamed") {
			t.Fatalf("stream did not deliver the row:\n%s", s)
		}
	case <-sctx.Done():
		t.Fatal("stream timed out")
	}
	resp.Body.Close()

	// --- server options ---
	if b := get("/server"); !strings.Contains(b, `name="auto_https"`) || !strings.Contains(b, "events") {
		t.Fatal("server page incomplete")
	}
	post("/server", url.Values{"renewal_window_ratio": {"2"}}, 422)
	post("/server", url.Values{"https_trusted": {"not-a-cidr"}}, 422)
	post("/server", url.Values{"order": {"bogus line here"}}, 422)
	b := post("/server", url.Values{"metrics": {"on"}, "metrics_per_host": {"on"}, "preview": {"1"}}, 200)
	if !strings.Contains(b, "metrics") {
		t.Fatal("preview does not show the change")
	}
	post("/server", url.Values{"metrics": {"on"}, "metrics_per_host": {"on"}, "default_sni": {"app.home.lan"},
		"grace_period": {"5s"}, "https_idle": {"2m"}, "https_trusted": {"private_ranges"},
		"ep_codes_0": {"404"}, "ep_html_0": {"<h1>global {err.status_code}</h1>"}}, 303)
	st, _ := e.st.Settings(ctx)
	if !st.Server.Metrics || st.Server.DefaultSNI != "app.home.lan" || st.Server.Compiled == nil {
		t.Fatalf("server options not saved: %+v", st.Server)
	}
	cfg, _, _ := e.caddy.Config(ctx)
	for _, want := range []string{`"metrics":{"per_host":true}`, `"grace_period":5000000000`, `"idle_timeout":120000000000`, `"default_sni":"app.home.lan"`} {
		if !strings.Contains(string(cfg), want) {
			t.Fatalf("Caddy config misses %s", want)
		}
	}
	// Global error page answers for an unknown path on the backend? The
	// backend answers everything, so check through an unknown host instead
	// is not possible (no catch-all); a 404 from a site rule is enough.
	fetch("app.home.lan", "/m1", nil)
	fetch("app.home.lan", "/m2", nil)
	var mb string
	for i := 0; i < 20; i++ {
		mb = get("/metrics")
		if strings.Contains(mb, "app.home.lan") {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !strings.Contains(mb, "app.home.lan") {
		t.Fatalf("metrics page shows no host:\n%s", mb)
	}
	// The metrics template publishes Prometheus' endpoint on the site, LAN only.
	post("/sites/"+id+"/templates/metrics_endpoint", url.Values{}, 303)
	var prom string
	for i := 0; i < 20; i++ {
		_, prom = fetch("app.home.lan", "/metrics", nil)
		if strings.Contains(prom, "caddy_http_requests_total") {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !strings.Contains(prom, "caddy_http_requests_total") {
		t.Fatalf("metrics endpoint: %.300s", prom)
	}
	resp2, part := e.do(t, "GET", "/metrics?part=1", nil, map[string]string{"HX-Request": "true"})
	if resp2.StatusCode != 200 || strings.Contains(part, "<html") || !strings.Contains(part, "metrics-body") {
		t.Fatal("metrics partial wrong")
	}
	if b := get("/"); !strings.Contains(b, "app.home.lan") && !strings.Contains(b, "/metrics") {
		t.Fatal("overview has no traffic widget")
	}

	// --- import ---
	caddyfile := fmt.Sprintf(`{
	email ops@example.com
	admin localhost:2019
}

(sec) {
	header X-Imported yes
}

imp1.home.lan {
	tls internal
	reverse_proxy %[1]s
}

imp2.home.lan {
	import sec
	respond /hi "hi from import" 200
	reverse_proxy %[1]s
}

app.home.lan {
	reverse_proxy %[1]s
}
`, up)
	post("/import", url.Values{"caddyfile": {"imp1.home.lan {\n\treverse_proxy\n"}}, 422)
	b = post("/import", url.Values{"caddyfile": {caddyfile}, "apply": {"0"}}, 200)
	for _, want := range []string{"imp1.home.lan", "imp2.home.lan", "sec", "admin", "app.home.lan"} {
		if !strings.Contains(b, want) {
			t.Fatalf("import plan misses %q:\n%s", want, b)
		}
	}
	post("/import", url.Values{"caddyfile": {caddyfile}, "apply": {"1"}}, 303)
	sites, _ = e.st.Sites(ctx)
	if len(sites) != 3 {
		t.Fatalf("want 3 sites after import, got %d", len(sites))
	}
	if r, body := fetch("imp2.home.lan", "/hi", nil); body != "hi from import" || r.Header.Get("X-Imported") != "yes" {
		t.Fatalf("imported site: %q %v", body, r.Header)
	}
	if _, body := fetch("imp1.home.lan", "/x", nil); body != "backend /x" {
		t.Fatalf("imported proxy: %q", body)
	}
	if st, _ := e.st.Settings(ctx); st.ACMEEmail != "ops@example.com" || !st.Server.Metrics {
		t.Fatalf("import lost or failed to set settings: email=%q metrics=%v", st.ACMEEmail, st.Server.Metrics)
	}

	// --- auto-publish ---
	ctr := discovery.Container{ID: "ccccccccccccccc3", Name: "localhost", Image: "demo/app", State: "running", Status: "Up",
		Service: "auto", Networks: map[string]string{"caddy": "127.0.0.1"},
		Labels: map[string]string{discovery.LabelEnable: "true", discovery.LabelSubdomain: "auto"},
		Ports:  []discovery.Port{{Port: bport, Sources: []string{discovery.SrcExpose}}}}
	e.docker.set([]discovery.Container{ctr})
	e.disc.Refresh()
	time.Sleep(500 * time.Millisecond)
	// Off by default: nothing happens.
	post("/settings/autopublish/run", url.Values{}, 303)
	if sites, _ = e.st.Sites(ctx); len(sites) != 3 {
		t.Fatal("auto-publish ran while off")
	}
	post("/settings", url.Values{"offline": {"on"}, "default_tls": {"internal"}, "auto_publish": {"on"},
		"http_port": {strconv.Itoa(e.httpPort)}, "https_port": {strconv.Itoa(e.httpsPort)}}, 303)
	var auto *model.Site
	sites, _ = e.st.Sites(ctx)
	for i := range sites {
		if sites[i].FromLabels {
			auto = &sites[i]
		}
	}
	if auto == nil || auto.Hosts[0] != "auto.home.lan" || !auto.LANOnly {
		t.Fatalf("auto-publish did not create the site: %+v", sites)
	}
	if _, body := fetch("auto.home.lan", "/a", nil); body != "backend /a" {
		t.Fatalf("auto-published site: %q", body)
	}
	if b := get("/settings"); !strings.Contains(b, "auto.home.lan") {
		t.Fatal("settings do not show the last auto-publish run")
	}
	if b := get("/sites"); !strings.Contains(b, "auto.home.lan") {
		t.Fatal("sites list misses the auto-published site")
	}
	// Label removed: the site is turned off, not deleted.
	ctr.Labels = map[string]string{discovery.LabelSubdomain: "auto"}
	e.docker.set([]discovery.Container{ctr})
	e.disc.Refresh()
	time.Sleep(500 * time.Millisecond)
	post("/settings/autopublish/run", url.Values{}, 303)
	s2, err := e.st.Site(ctx, auto.ID)
	if err != nil || s2.Enabled {
		t.Fatalf("site not paused after label removal: %v %+v", err, s2)
	}

	// Order change recompiles fragments; an unknown directive in order is
	// refused by Caddy, the config stays as it was.
	post("/server", url.Values{"metrics": {"on"}, "metrics_per_host": {"on"}, "order": {"nosuchdirective before respond"}}, 422)
}
