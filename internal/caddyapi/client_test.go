package caddyapi_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/caddyapi"
	"github.com/caddy-panel/caddy-panel/internal/caddycfg"
	"github.com/caddy-panel/caddy-panel/internal/model"
)

// startCaddy runs a real Caddy (CADDY_BIN) with its admin API on a temp socket.
func startCaddy(t *testing.T) (*caddyapi.Client, string) {
	t.Helper()
	bin := os.Getenv("CADDY_BIN")
	if bin == "" {
		t.Skip("CADDY_BIN not set")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "admin.sock")
	admin := "unix/" + sock + "|0600"
	initCfg := fmt.Sprintf(`{"admin":{"listen":%q}}`, admin)
	cfgPath := filepath.Join(dir, "init.json")
	os.WriteFile(cfgPath, []byte(initCfg), 0o600)
	cmd := exec.Command(bin, "run", "--config", cfgPath)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir+"/data", "XDG_CONFIG_HOME="+dir+"/config", "HOME="+dir)
	logf, _ := os.Create(filepath.Join(dir, "caddy.log"))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(logf.Name())
			t.Logf("caddy log:\n%s", b)
		}
	})
	c := caddyapi.New(admin)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := c.Ping(context.Background()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("caddy did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return c, admin
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestPublishInternalCA: publish a backend with the built-in CA and make an
// HTTPS request that verifies the chain against the CA root from /pki/ca.
func TestPublishInternalCA(t *testing.T) {
	c, admin := startCaddy(t)
	ctx := context.Background()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from backend, host=%s", r.Host)
	}))
	defer backend.Close()

	st := model.DefaultSettings()
	st.AdminListen = admin
	st.HTTPPort, st.HTTPSPort = freePort(t), freePort(t)
	s := model.Site{
		ID: "grafana", Name: "grafana", Hosts: []string{"grafana.home.lan"}, Enabled: true,
		TLSMode:   model.TLSInternal,
		Upstreams: []model.Upstream{{Dial: strings.TrimPrefix(backend.URL, "http://"), Scheme: model.SchemeHTTP}},
	}
	cfg, err := caddycfg.Build(model.Desired{Settings: st, Sites: []model.Site{s}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.LoadRetry(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	ca, err := c.PKICA(ctx, "local")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ca.RootCertificate, "BEGIN CERTIFICATE") {
		t.Fatalf("no root cert: %+v", ca)
	}
	if ca.Name != "Berth Local CA" {
		t.Errorf("CA name = %q", ca.Name)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca.RootCertificate))
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "grafana.home.lan"},
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, fmt.Sprintf("127.0.0.1:%d", st.HTTPSPort))
		},
	}}
	var body []byte
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, err := hc.Get("https://grafana.home.lan/")
		if err == nil {
			body, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("https request failed: %v", err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !strings.Contains(string(body), "hello from backend") {
		t.Fatalf("unexpected body %q", body)
	}

	ups, err := c.Upstreams(ctx)
	if err != nil || len(ups) == 0 {
		t.Fatalf("upstreams: %v %v", ups, err)
	}
	if _, err := c.ByID(ctx, caddycfg.RouteID("grafana")); err != nil {
		t.Fatalf("route by @id: %v", err)
	}
}

// TestInvalidConfigKeepsOld: a bad config is rejected with a readable error
// and the running config stays in place.
func TestInvalidConfigKeepsOld(t *testing.T) {
	c, admin := startCaddy(t)
	ctx := context.Background()
	st := model.DefaultSettings()
	st.AdminListen = admin
	st.HTTPPort, st.HTTPSPort = freePort(t), freePort(t)
	good, _ := caddycfg.Build(model.Desired{Settings: st})
	if err := c.LoadRetry(ctx, good); err != nil {
		t.Fatal(err)
	}
	before, _, _ := c.Config(ctx)

	bad := []byte(fmt.Sprintf(`{"admin":{"listen":%q},"apps":{"http":{"servers":{"x":{"listen":[":%d"],"routes":[{"handle":[{"handler":"no_such_handler"}]}]}}}}}`, admin, freePort(t)))
	err := c.LoadRetry(ctx, bad)
	var apiErr *caddyapi.APIError
	if !errors.As(err, &apiErr) || !strings.Contains(apiErr.Message, "no_such_handler") {
		t.Fatalf("expected readable API error, got %v", err)
	}
	after, _, _ := c.Config(ctx)
	if string(before) != string(after) {
		t.Fatalf("config changed after failed load:\n%s\n%s", before, after)
	}
}

func TestStaleEtag(t *testing.T) {
	c, admin := startCaddy(t)
	ctx := context.Background()
	st := model.DefaultSettings()
	st.AdminListen = admin
	cfg, _ := caddycfg.Build(model.Desired{Settings: st})
	err := c.Replace(ctx, cfg, `"/config/ deadbeef"`)
	if !errors.Is(err, caddyapi.ErrPreconditionFailed) {
		t.Fatalf("expected 412, got %v", err)
	}
	if err := c.LoadRetry(ctx, cfg); err != nil {
		t.Fatal(err)
	}
}
