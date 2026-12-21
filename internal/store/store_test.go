package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	_ "github.com/go-sql-driver/mysql"

	"github.com/caddy-panel/caddy-panel/internal/model"
	"github.com/caddy-panel/caddy-panel/internal/store"
)

// openTest creates a throw-away database. PANEL_TEST_DSN must point at a
// MariaDB server with rights to CREATE/DROP DATABASE, e.g.
// "root@unix(/run/mysqld/mysqld.sock)/".
func openTest(t *testing.T) *store.Store {
	t.Helper()
	dsn := os.Getenv("PANEL_TEST_DSN")
	if dsn == "" {
		t.Skip("PANEL_TEST_DSN not set")
	}
	admin, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("panel_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE " + name + " CHARACTER SET utf8mb4"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec("DROP DATABASE " + name); admin.Close() })
	i := strings.LastIndex(dsn, "/")
	s, err := store.Open(context.Background(), dsn[:i+1]+name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestFirstAdminOnlyOnce(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if n, _ := s.CountUsers(ctx); n != 0 {
		t.Fatal("expected empty")
	}
	if _, err := s.CreateFirstAdmin(ctx, "admin", "h"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateFirstAdmin(ctx, "evil", "h"); err == nil {
		t.Fatal("second setup must fail")
	}
}

func TestSitesAndHostConflicts(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a := &model.Site{Name: "grafana", Enabled: true, Hosts: []string{"Grafana.home.lan"},
		Upstreams: []model.Upstream{{Dial: "grafana:3000", Scheme: model.SchemeHTTP}}, TLSMode: model.TLSInternal}
	if err := s.SaveSite(ctx, a); err != nil {
		t.Fatal(err)
	}
	b := &model.Site{Name: "dup", Enabled: true, Hosts: []string{"grafana.home.lan"},
		Upstreams: []model.Upstream{{Dial: "x:1", Scheme: model.SchemeHTTP}}}
	var taken *store.ErrHostTaken
	if err := s.SaveSite(ctx, b); !errors.As(err, &taken) {
		t.Fatalf("expected host conflict, got %v", err)
	}
	got, err := s.Site(ctx, a.ID)
	if err != nil || got.Hosts[0] != "grafana.home.lan" || got.Upstreams[0].Dial != "grafana:3000" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	a.Hosts = append(a.Hosts, "metrics.home.lan")
	if err := s.SaveSite(ctx, a); err != nil {
		t.Fatal(err)
	}
	all, _ := s.Sites(ctx)
	if len(all) != 1 || len(all[0].Hosts) != 2 {
		t.Fatalf("sites: %+v", all)
	}
	s.SetSiteEnabled(ctx, a.ID, false)
	got, _ = s.Site(ctx, a.ID)
	if got.Enabled {
		t.Fatal("expected disabled")
	}
	if err := s.DeleteSite(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if owner, _ := s.HostOwner(ctx, "metrics.home.lan"); owner != "" {
		t.Fatal("hosts must cascade")
	}
}

func TestSettingsVersionsSessions(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	st, _ := s.Settings(ctx)
	st.Offline = true
	st.PanelHost = "panel.home.lan"
	if err := s.SaveSettings(ctx, st); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Settings(ctx)
	if !got.Offline || got.PanelHost != "panel.home.lan" {
		t.Fatalf("settings: %+v", got)
	}
	s.AddVersion(ctx, store.Version{Config: "{}", Model: "{}", SHA256: strings.Repeat("a", 64), Status: "applied"}, nil)
	s.AddVersion(ctx, store.Version{Config: "{bad}", Model: "{}", SHA256: strings.Repeat("b", 64), Status: "failed", Error: "boom"}, nil)
	last, err := s.LastApplied(ctx)
	if err != nil || last.Config != "{}" {
		t.Fatalf("last applied: %+v %v", last, err)
	}
	uid, _ := s.CreateFirstAdmin(ctx, "admin", "h")
	sess := store.Session{ID: strings.Repeat("c", 64), UserID: uid, CSRFToken: strings.Repeat("d", 64), ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.CreateSession(ctx, sess, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByID(ctx, sess.ID); err != nil {
		t.Fatal(err)
	}
	s.DeleteUserSessions(ctx, uid)
	if _, err := s.SessionByID(ctx, sess.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("expected session gone")
	}
	if err := s.AddBaseDomain(ctx, model.BaseDomain{Domain: "home.lan", DefaultTLS: model.TLSInternal}); err != nil {
		t.Fatal(err)
	}
	bds, _ := s.BaseDomains(ctx)
	if len(bds) != 1 || !bds[0].IsDefault {
		t.Fatalf("base domains: %+v", bds)
	}
}

// An audit record is always written: fields longer than their columns are
// cut (on character boundaries), not rejected by the database. A login
// attempt with a huge user name used to leave no trace at all.
func TestAuditFitsColumns(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	long := strings.Repeat("a", 300)
	cyr := strings.Repeat("я", 300) // 2 bytes per character
	for _, e := range []store.AuditEntry{
		{Username: long, IP: "203.0.113.7", Action: "login.failed"},
		{Username: cyr, IP: long, Action: "login.failed", Target: cyr, Details: strings.Repeat("д", 40000)},
		{Username: "bad\xffutf8", Action: long, Target: "ok\xc3"},
	} {
		if err := st.Audit(ctx, e); err != nil {
			t.Fatalf("audit record refused: %v", err)
		}
	}
	list, err := st.AuditLog(ctx, 10)
	if err != nil || len(list) != 3 {
		t.Fatalf("audit log: %d entries, %v", len(list), err)
	}
	for _, e := range list {
		if n := len([]rune(e.Username)); n > 64 {
			t.Errorf("username has %d characters", n)
		}
		if n := len([]rune(e.Target)); n > 255 {
			t.Errorf("target has %d characters", n)
		}
		if !utf8.ValidString(e.Username) || !utf8.ValidString(e.Target) {
			t.Errorf("invalid UTF-8 stored: %q %q", e.Username, e.Target)
		}
	}
	var n int
	st.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE username = ?", strings.Repeat("я", 64)).Scan(&n)
	if n != 1 {
		t.Errorf("a 300-character Cyrillic name should be stored as its first 64 characters, found %d rows", n)
	}
}

// Blobs that a stored version still refers to survive cleanup, so that
// version can be rolled back to; unreferenced ones are deleted.
func TestDeleteUnusedBlobs(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	put := func(name string) string {
		id, err := st.PutBlob(ctx, store.Blob{Kind: "cert", Name: name, Data: []byte(name)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	used, unused := put("used"), put("unused")
	model := `{"pki":{"certs":[{"id":"c1","cert_blob":"` + used + `"}]}}`
	if _, err := st.AddVersion(ctx, store.Version{Comment: "v", Config: "{}", Model: model, SHA256: "x", Status: "applied"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteUnusedBlobs(ctx, used, unused, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Blob(ctx, used); err != nil {
		t.Fatalf("a blob referenced by a stored version was deleted: %v", err)
	}
	if _, err := st.Blob(ctx, unused); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the unreferenced blob should be gone: %v", err)
	}
}
