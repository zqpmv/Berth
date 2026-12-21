package apply_test

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/caddy-panel/caddy-panel/internal/apply"
	"github.com/caddy-panel/caddy-panel/internal/caddyapi"
	"github.com/caddy-panel/caddy-panel/internal/model"
	"github.com/caddy-panel/caddy-panel/internal/store"
)

func TestDiff(t *testing.T) {
	d := apply.Diff("a\nb\nc\n", "a\nB\nc\nd\n", -1)
	var ops string
	for _, l := range d {
		ops += string(l.Op)
	}
	if ops != " -+ +" {
		t.Fatalf("ops = %q", ops)
	}
	if apply.Changed(apply.Diff("x", "x", 3)) {
		t.Fatal("no change expected")
	}
}

func TestSameJSON(t *testing.T) {
	if !apply.SameJSON([]byte(`{"a":1,"b":[1,2]}`), []byte(`{ "b":[1,2], "a":1.0 }`)) {
		t.Fatal("should be equal")
	}
	if apply.SameJSON([]byte(`{"a":1}`), []byte(`{"a":2}`)) {
		t.Fatal("should differ")
	}
}

// env starts a real Caddy and a throw-away database.
func env(t *testing.T) (*apply.Applier, *store.Store, *caddyapi.Client, model.Settings) {
	t.Helper()
	bin, dsn := os.Getenv("CADDY_BIN"), os.Getenv("PANEL_TEST_DSN")
	if bin == "" || dsn == "" {
		t.Skip("CADDY_BIN and PANEL_TEST_DSN required")
	}
	ctx := context.Background()
	adm, _ := sql.Open("mysql", dsn)
	name := fmt.Sprintf("panel_test_%d", time.Now().UnixNano())
	if _, err := adm.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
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
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	c := caddyapi.New(admin)
	for i := 0; c.Ping(ctx) != nil; i++ {
		if i > 100 {
			t.Fatal("caddy did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}
	s := model.DefaultSettings()
	s.AdminListen = admin
	s.HTTPPort, s.HTTPSPort = port(t), port(t)
	if err := st.SaveSettings(ctx, s); err != nil {
		t.Fatal(err)
	}
	return apply.New(st, c, "", slog.New(slog.NewTextHandler(io.Discard, nil))), st, c, s
}

func port(t *testing.T) int {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestChangeRollbackReconcile(t *testing.T) {
	a, st, c, settings := env(t)
	ctx := context.Background()

	a.Reconcile(ctx) // no versions yet → initial apply
	if v, err := st.LastApplied(ctx); err != nil || v.Comment != "initial config" {
		t.Fatalf("initial version: %+v %v", v, err)
	}

	site := &model.Site{Name: "whoami", Enabled: true, Hosts: []string{"whoami.home.lan"}, TLSMode: model.TLSInternal,
		Upstreams: []model.Upstream{{Dial: "127.0.0.1:9", Scheme: model.SchemeHTTP}}}
	v1, err := a.Change(ctx, apply.System, "add whoami",
		func(d *model.Desired) error { d.Sites = append(d.Sites, *site); return nil },
		func(ctx context.Context) error { return st.SaveSite(ctx, site) })
	if err != nil {
		t.Fatal(err)
	}
	running, _, _ := c.Config(ctx)
	if !strings.Contains(string(running), "whoami.home.lan") {
		t.Fatal("site not in running config")
	}

	// A change Caddy rejects must not be persisted. Port 1 on another
	// "server" with the same port as https triggers a listener conflict.
	bad := settings
	bad.HTTPPort = settings.HTTPSPort // http and https servers on one port with different TLS → rejected
	saved := false
	_, err = a.Change(ctx, apply.System, "bad change",
		func(d *model.Desired) error {
			d.Settings = bad
			d.Sites = append(d.Sites, model.Site{ID: "plain", Name: "plain", Enabled: true, Hosts: []string{"plain.home.lan"},
				TLSMode: model.TLSNone, Upstreams: []model.Upstream{{Dial: "127.0.0.1:9", Scheme: model.SchemeHTTP}}})
			return nil
		},
		func(ctx context.Context) error { saved = true; return nil })
	if err == nil {
		t.Fatal("expected Caddy to reject the config")
	}
	if saved {
		t.Fatal("rejected change was persisted")
	}
	if !strings.Contains(err.Error(), "Caddy") {
		t.Errorf("error should be human readable: %v", err)
	}
	running, _, _ = c.Config(ctx)
	if !strings.Contains(string(running), "whoami.home.lan") {
		t.Fatal("working site lost after rejected change")
	}

	// Remove the site, then roll back to v1.
	if _, err := a.Change(ctx, apply.System, "delete whoami",
		func(d *model.Desired) error { d.Sites = nil; return nil },
		func(ctx context.Context) error { return st.DeleteSite(ctx, site.ID) }); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Rollback(ctx, apply.System, v1); err != nil {
		t.Fatal(err)
	}
	sites, _ := st.Sites(ctx)
	if len(sites) != 1 || sites[0].Hosts[0] != "whoami.home.lan" {
		t.Fatalf("rollback did not restore model: %+v", sites)
	}

	// Simulate a Caddy restart with an empty config → reconcile re-applies.
	if err := c.LoadRetry(ctx, []byte(fmt.Sprintf(`{"admin":{"listen":%q}}`, settings.AdminListen))); err != nil {
		t.Fatal(err)
	}
	a.Reconcile(ctx)
	running, _, _ = c.Config(ctx)
	if !strings.Contains(string(running), "whoami.home.lan") || !a.Status().InSync {
		t.Fatal("reconcile did not restore config")
	}
	log, _ := st.AuditLog(ctx, 50)
	found := false
	for _, e := range log {
		if e.Action == "config.resync" {
			found = true
		}
	}
	if !found {
		t.Fatal("resync not audited")
	}

	// Preview reports added hosts and new certificates.
	d, _ := a.Desired(ctx)
	d.Sites = append(d.Sites, model.Site{ID: "new", Name: "new", Enabled: true, Hosts: []string{"new.home.lan"},
		Upstreams: []model.Upstream{{Dial: "x:80", Scheme: model.SchemeHTTP}}})
	p, err := a.Preview(ctx, d)
	if err != nil || !p.Changed || len(p.AddedHosts) != 1 || len(p.NewCerts) != 1 {
		t.Fatalf("preview: %+v %v", p, err)
	}
}
