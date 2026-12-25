package web_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/zqpmv/Berth/internal/apply"
	"github.com/zqpmv/Berth/internal/autopub"
	"github.com/zqpmv/Berth/internal/backup"
	"github.com/zqpmv/Berth/internal/caddyapi"
	"github.com/zqpmv/Berth/internal/discovery"
	"github.com/zqpmv/Berth/internal/secret"
	"github.com/zqpmv/Berth/internal/store"
	"github.com/zqpmv/Berth/internal/web"
	webassets "github.com/zqpmv/Berth/web"
)

// fakeDocker is a static Provider.
type fakeDocker struct {
	mu   sync.Mutex
	list []discovery.Container
}

func (f *fakeDocker) Name() string { return "fake" }
func (f *fakeDocker) List(context.Context) ([]discovery.Container, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]discovery.Container(nil), f.list...), nil
}

func (f *fakeDocker) set(list []discovery.Container) {
	f.mu.Lock()
	f.list = list
	f.mu.Unlock()
}
func (f *fakeDocker) Events(ctx context.Context) <-chan discovery.Event {
	ch := make(chan discovery.Event)
	go func() { <-ctx.Done(); close(ch) }()
	return ch
}
func (f *fakeDocker) Connect(context.Context, string, string) error { return nil }
func (f *fakeDocker) CanWrite() bool                                { return false }

type env struct {
	panel     *httptest.Server
	client    *http.Client
	caddy     *caddyapi.Client
	httpsPort int
	httpPort  int
	st        *store.Store
	dir       string
	logDir    string
	docker    *fakeDocker
	disc      *discovery.Service
	backup    *backup.Service
	stopCaddy func()
	ap        *apply.Applier
}

func port(t *testing.T) int {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func setup(t *testing.T, backendPort int) *env {
	t.Helper()
	return setupWith(t, []discovery.Container{
		{ID: "aaaaaaaaaaaaaaaa1", Name: "localhost", Image: "traefik/whoami", State: "running", Status: "Up",
			Project: "demo", Service: "whoami", Networks: map[string]string{"caddy": "127.0.0.1"},
			Labels: map[string]string{discovery.LabelSubdomain: "whoami"},
			Ports:  []discovery.Port{{Port: backendPort, Sources: []string{discovery.SrcExpose}}}},
		{ID: "bbbbbbbbbbbbbbbb2", Name: "postgres", Image: "postgres:17", State: "running",
			Networks: map[string]string{"backend": "10.0.0.5"},
			Ports:    []discovery.Port{{Port: 5432, Sources: []string{discovery.SrcExpose}, Protocol: discovery.ProtoTCP}}},
	})
}

func setupWith(t *testing.T, containers []discovery.Container) *env {
	t.Helper()
	bin, dsn := os.Getenv("CADDY_BIN"), os.Getenv("PANEL_TEST_DSN")
	if bin == "" || dsn == "" {
		t.Skip("CADDY_BIN and PANEL_TEST_DSN required")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	adm, _ := sql.Open("mysql", dsn)
	name := fmt.Sprintf("panel_test_%d", time.Now().UnixNano())
	adm.Exec("CREATE DATABASE " + name)
	t.Cleanup(func() { adm.Exec("DROP DATABASE " + name); adm.Close() })
	st, err := store.Open(ctx, dsn[:strings.LastIndex(dsn, "/")+1]+name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	dir := t.TempDir()
	admin := "unix/" + filepath.Join(dir, "a.sock") + "|0600"
	cfg := filepath.Join(dir, "init.json")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"admin":{"listen":%q}}`, admin)), 0o600)
	cmd := exec.Command(bin, "run", "--config", cfg)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir, "HOME="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var stopOnce sync.Once
	stopCaddy := func() { stopOnce.Do(func() { cmd.Process.Kill(); cmd.Wait() }) }
	t.Cleanup(stopCaddy)
	c := caddyapi.New(admin)
	for i := 0; c.Ping(ctx) != nil; i++ {
		if i > 100 {
			t.Fatal("caddy did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}

	s, _ := st.Settings(ctx)
	s.AdminListen = admin
	s.HTTPPort, s.HTTPSPort = port(t), port(t)
	if os.Getenv("PANEL_TEST_STD_PORTS") == "1" { // inside `unshare -rn`: real 80/443 for ACME challenges
		s.HTTPPort, s.HTTPSPort = 80, 443
	}
	st.SaveSettings(ctx, s)

	logw := io.Discard
	if os.Getenv("PANEL_TEST_LOG") == "1" {
		logw = os.Stderr
	}
	log := slog.New(slog.NewTextHandler(logw, nil))
	key := make([]byte, 32)
	rand.Read(key)
	box, _ := secret.New([]byte(base64.StdEncoding.EncodeToString(key)))
	files := filepath.Join(dir, "files")
	os.MkdirAll(files, 0o700)
	logDir := filepath.Join(dir, "logs")
	ap := apply.New(st, c, "", log).WithFiles(box, files).WithLogs(logDir)
	fd := &fakeDocker{list: containers}
	disc := discovery.NewService(fd, discovery.Options{Network: "caddy", Logger: log})
	go disc.Run(ctx)
	time.Sleep(300 * time.Millisecond)

	bk := backup.New(st, ap, filepath.Join(dir, "backups"), filepath.Join(dir, "caddy"), log)
	srv, err := web.New(web.Config{
		Store: st, Applier: ap, Caddy: c, Discovery: disc, Logger: log, Backup: bk,
		Checker: web.NewChecker(fmt.Sprintf("127.0.0.1:%d", s.HTTPSPort)),
		Assets:  webassets.FS, CaddyNetwork: "caddy", DevNoSecure: true,
		StorageDir: filepath.Join(dir, "caddy"), AutoPublish: autopub.New(st, ap, disc, log),
	})
	if err != nil {
		t.Fatal(err)
	}
	panel := httptest.NewServer(srv)
	t.Cleanup(panel.Close)
	jar, _ := cookiejar.New(nil)
	return &env{panel: panel, caddy: c, httpsPort: s.HTTPSPort, httpPort: s.HTTPPort, st: st, dir: dir,
		logDir: logDir, docker: fd, disc: disc, backup: bk, stopCaddy: stopCaddy, ap: ap,
		client: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (e *env) do(t *testing.T, method, path string, form url.Values, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, e.panel.URL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

var csrfRe = regexp.MustCompile(`"X-CSRF-Token":"([0-9a-f]{64})"`)

func TestFirstRunPublishAndRollback(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "whoami ok host=%s", r.Host)
	}))
	defer backend.Close()
	bport, _ := strconv.Atoi(backend.URL[strings.LastIndex(backend.URL, ":")+1:])
	e := setup(t, bport)
	ctx := context.Background()

	// Unauthenticated → setup wizard.
	resp, _ := e.do(t, "GET", "/", nil, nil)
	if loc := resp.Header.Get("Location"); loc != "/setup" {
		t.Fatalf("expected redirect to /setup, got %d %s", resp.StatusCode, loc)
	}
	// Weak password rejected.
	resp, body := e.do(t, "POST", "/setup", url.Values{"username": {"admin"}, "password": {"short"}, "password2": {"short"},
		"base_domain": {"home.lan"}, "default_tls": {"internal"}}, nil)
	if resp.StatusCode != 422 || !strings.Contains(body, "12") {
		t.Fatalf("weak password: %d", resp.StatusCode)
	}
	// Cross-site POST rejected.
	resp, _ = e.do(t, "POST", "/setup", url.Values{"username": {"admin"}}, map[string]string{"Origin": "https://evil.example"})
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin setup should be 403, got %d", resp.StatusCode)
	}
	pw := "correct horse battery staple"
	resp, _ = e.do(t, "POST", "/setup", url.Values{"username": {"admin"}, "password": {pw}, "password2": {pw},
		"base_domain": {"home.lan"}, "default_tls": {"internal"}, "offline": {"on"}}, nil)
	if resp.StatusCode != 303 {
		t.Fatalf("setup: %d", resp.StatusCode)
	}
	// Setup cannot be replayed.
	resp, _ = e.do(t, "GET", "/setup", nil, nil)
	if resp.Header.Get("Location") != "/login" {
		t.Fatal("setup must be closed after first admin")
	}

	// Every page renders.
	var csrf string
	for _, p := range []string{"/", "/containers", "/sites", "/sites/new", "/pki", "/history", "/settings", "/audit", "/public/ca/"} {
		resp, body := e.do(t, "GET", p, nil, nil)
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s: %d\n%s", p, resp.StatusCode, body)
		}
		if m := csrfRe.FindStringSubmatch(body); m != nil {
			csrf = m[1]
		}
		if resp.Header.Get("Content-Security-Policy") == "" {
			t.Fatalf("no CSP on %s", p)
		}
	}
	if csrf == "" {
		t.Fatal("no CSRF token in pages")
	}
	_, body = e.do(t, "GET", "/containers/table", nil, nil)
	if !strings.Contains(body, "localhost") || !strings.Contains(body, "postgres") {
		t.Fatalf("containers table missing rows:\n%s", body)
	}

	// POST without CSRF token is rejected.
	resp, _ = e.do(t, "POST", "/containers/aaaaaaaaaaaa/publish", url.Values{"subdomain": {"x"}}, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("missing CSRF should be 403, got %d", resp.StatusCode)
	}
	hx := map[string]string{"X-CSRF-Token": csrf, "HX-Request": "true"}

	// Drawer is prefilled: subdomain from label, port preselected.
	_, body = e.do(t, "GET", "/containers/aaaaaaaaaaaa/publish", nil, hx)
	if !strings.Contains(body, `value="whoami"`) || !strings.Contains(body, fmt.Sprintf(`value="%d" selected`, bport)) {
		t.Fatalf("drawer not prefilled:\n%s", body)
	}
	pub := url.Values{"subdomain": {"whoami"}, "base": {"home.lan"}, "port": {strconv.Itoa(bport)}, "scheme": {"http"},
		"tls": {""}, "lan_only": {"on"}, "maintenance": {"on"}}
	_, body = e.do(t, "POST", "/containers/aaaaaaaaaaaa/preview", pub, hx)
	if !strings.Contains(body, "whoami.home.lan") {
		t.Fatalf("preview missing host:\n%s", body)
	}
	resp, body = e.do(t, "POST", "/containers/aaaaaaaaaaaa/publish", pub, hx)
	if resp.StatusCode != 200 || !strings.Contains(body, "https://whoami.home.lan") {
		t.Fatalf("publish: %d\n%s", resp.StatusCode, body)
	}
	// Same host again → friendly conflict.
	resp, body = e.do(t, "POST", "/containers/aaaaaaaaaaaa/publish", pub, hx)
	if resp.StatusCode != 422 || !strings.Contains(body, "whoami.home.lan") {
		t.Fatalf("conflict: %d", resp.StatusCode)
	}

	// HTTPS through Caddy, chain verified against the CA root served by the panel.
	resp, rootPEM := e.do(t, "GET", "/pki/root.crt", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(rootPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("root download: %d", resp.StatusCode)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(rootPEM))
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, fmt.Sprintf("127.0.0.1:%d", e.httpsPort))
		},
	}}
	var got string
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); { // by the clock: issuing a certificate is slow on a busy machine
		if r, err := hc.Get("https://whoami.home.lan/"); err == nil {
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			got = string(b)
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !strings.Contains(got, "whoami ok host=whoami.home.lan") {
		t.Fatalf("proxied response = %q", got)
	}
	for _, f := range []string{"root.der", "root.mobileconfig"} {
		if resp, _ := e.do(t, "GET", "/public/ca/"+f, nil, nil); resp.StatusCode != 200 {
			t.Fatalf("public %s: %d", f, resp.StatusCode)
		}
	}

	// Site list, status partial, Caddyfile view.
	sites, _ := e.st.Sites(ctx)
	if len(sites) != 1 || sites[0].ContainerName != "localhost" {
		t.Fatalf("sites: %+v", sites)
	}
	id := sites[0].ID
	_, body = e.do(t, "GET", "/sites/"+id+"/status", nil, hx)
	if !strings.Contains(body, "pill-green") {
		t.Fatalf("backend should be up:\n%s", body)
	}
	_, body = e.do(t, "GET", "/sites/"+id+"/caddyfile", nil, nil)
	if !strings.Contains(body, "tls internal") || !strings.Contains(body, "reverse_proxy localhost:") {
		t.Fatalf("caddyfile:\n%s", body)
	}

	// Delete the site, then roll back to the publish version.
	versions, _ := e.st.Versions(ctx, 10)
	var publishVersion int64
	for _, v := range versions {
		if strings.HasPrefix(v.Comment, "publish ") {
			publishVersion = v.ID
		}
	}
	resp, _ = e.do(t, "POST", "/sites/"+id+"/delete", url.Values{"_csrf": {csrf}}, nil)
	if resp.StatusCode != 303 {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if running, _, _ := e.caddy.Config(ctx); strings.Contains(string(running), "whoami.home.lan") {
		t.Fatal("route still present after delete")
	}
	resp, _ = e.do(t, "POST", fmt.Sprintf("/history/%d/rollback", publishVersion), url.Values{"_csrf": {csrf}}, nil)
	if resp.StatusCode != 303 {
		t.Fatalf("rollback: %d", resp.StatusCode)
	}
	if running, _, _ := e.caddy.Config(ctx); !strings.Contains(string(running), "whoami.home.lan") {
		t.Fatal("rollback did not restore the route")
	}

	// Offline mode blocks public ACME.
	resp, body = e.do(t, "POST", "/sites", url.Values{"_csrf": {csrf}, "name": {"pub"}, "hosts": {"blog.example.com"},
		"upstreams": {"blog:80"}, "scheme": {"http"}, "tls": {"public_acme"}, "enabled": {"on"}}, nil)
	if resp.StatusCode != 422 {
		t.Fatalf("offline public ACME should be refused, got %d\n%s", resp.StatusCode, body)
	}

	// Audit log has entries; logout-all kills the session.
	log, _ := e.st.AuditLog(ctx, 100)
	if len(log) < 4 {
		t.Fatalf("audit log too short: %d", len(log))
	}
	e.do(t, "POST", "/logout-all", url.Values{"_csrf": {csrf}}, nil)
	resp, _ = e.do(t, "GET", "/sites", nil, nil)
	if resp.Header.Get("Location") != "/login" {
		t.Fatal("session should be gone after logout-all")
	}

	// Login rate limit: 5 failures → 429.
	for i := 0; i < 5; i++ {
		e.do(t, "POST", "/login", url.Values{"username": {"admin"}, "password": {"nope"}}, nil)
	}
	resp, _ = e.do(t, "POST", "/login", url.Values{"username": {"admin"}, "password": {pw}}, nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected lockout, got %d", resp.StatusCode)
	}
}
