package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/caddy-panel/caddy-panel/internal/apply"
	"github.com/caddy-panel/caddy-panel/internal/store"
)

// archive packs files the way create does.
func archive(t *testing.T, password string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	gz.Close()
	out, err := seal(buf.Bytes(), password)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A restore that fails half-way must not leave its database connection with
// foreign-key checks switched off: the connection goes back to the pool, and
// a later delete on it would silently skip its cascades.
func TestFailedRestoreKeepsForeignKeyChecks(t *testing.T) {
	dsn := os.Getenv("PANEL_TEST_DSN")
	if dsn == "" {
		t.Skip("PANEL_TEST_DSN required")
	}
	ctx := context.Background()
	adm, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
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
	// One connection: whatever the restore leaves behind is what we get next.
	st.DB().SetMaxOpenConns(1)

	if _, err := st.DB().Exec("INSERT INTO base_domains (domain) VALUES ('keep.lan')"); err != nil {
		t.Fatal(err)
	}
	svc := New(st, nil, t.TempDir(), "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	// The second row repeats the first one's unique domain: the insert fails
	// after the checks were switched off and the tables cleared.
	data := archive(t, "backup password 1", map[string]string{
		"manifest.json":         `{"app":"berth","format":1,"schema_version":1}`,
		"db/base_domains.jsonl": `{"id":"1","domain":"dup.lan","default_tls":"","is_default":"0"}` + "\n" + `{"id":"2","domain":"dup.lan","default_tls":"","is_default":"0"}` + "\n",
	})
	if _, err := svc.Restore(ctx, data, "backup password 1", apply.Actor{Username: "test"}); err == nil || !strings.Contains(err.Error(), "restore base_domains") {
		t.Fatalf("the restore should fail on the duplicate row, got: %v", err)
	}

	var fk int
	if err := st.DB().QueryRow("SELECT @@SESSION.foreign_key_checks").Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if fk != 1 {
		t.Fatal("the pooled connection was left with FOREIGN_KEY_CHECKS = 0")
	}
	// The failed restore changed nothing.
	var n int
	if err := st.DB().QueryRow("SELECT COUNT(*) FROM base_domains WHERE domain = 'keep.lan'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("data after the failed restore: %d rows (%v)", n, err)
	}
	// And cascades still work on that connection.
	if _, err := st.DB().Exec("INSERT INTO sites (id, name, upstreams) VALUES ('s1', 's1', '[]')"); err != nil {
		t.Skipf("cannot insert a bare site row here: %v", err)
	}
	if _, err := st.DB().Exec("INSERT INTO site_hosts (host, site_id) VALUES ('a.keep.lan', 's1')"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec("DELETE FROM sites WHERE id = 's1'"); err != nil {
		t.Fatal(err)
	}
	if err := st.DB().QueryRow("SELECT COUNT(*) FROM site_hosts").Scan(&n); err != nil || n != 0 {
		t.Fatalf("site_hosts rows after deleting the site: %d (%v): the delete did not cascade", n, err)
	}
}
