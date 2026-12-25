package web_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zqpmv/Berth/internal/store"
)

// With "versions to keep" set, the history stops growing: every apply
// deletes what is beyond the limit, a key that only deleted versions named
// goes with them, and rollback keeps working for the versions that remain.
func TestHistoryRetention(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer backend.Close()
	up := strings.TrimPrefix(backend.URL, "http://")
	e := setupWith(t, nil)
	ctx := context.Background()
	csrf := e.firstRun(t, true)

	settings := func(extra url.Values) (*http.Response, string) {
		f := url.Values{"_csrf": {csrf}, "offline": {"on"}, "default_tls": {"internal"}, "active_probe": {"on"},
			"http_port": {fmt.Sprint(e.httpPort)}, "https_port": {fmt.Sprint(e.httpsPort)}}
		for k, v := range extra {
			f[k] = v
		}
		return e.do(t, "POST", "/settings", f, nil)
	}
	count := func() int {
		n, err := e.st.CountVersions(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	site := func(i int) {
		t.Helper()
		f := url.Values{"_csrf": {csrf}, "name": {fmt.Sprintf("s%d", i)}, "hosts": {fmt.Sprintf("s%d.home.lan", i)},
			"upstreams": {up}, "scheme": {"http"}, "enabled": {"on"}, "tls": {"internal"}}
		if resp, body := e.do(t, "POST", "/sites", f, nil); resp.StatusCode != 303 {
			t.Fatalf("site %d: %d\n%s", i, resp.StatusCode, body)
		}
	}

	// A new install keeps the default number of versions.
	if st, _ := e.st.Settings(ctx); st.HistoryKeep != 500 || st.HistoryDays != 0 {
		t.Fatalf("default retention: keep %d, days %d", st.HistoryKeep, st.HistoryDays)
	}
	// A key that only an early version refers to.
	orphan, err := e.st.PutBlob(ctx, store.Blob{Kind: "key", Name: "removed long ago", Data: []byte("k")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.AddVersion(ctx, store.Version{Comment: "old", Config: "{}", Model: `{"k":"` + orphan + `"}`, SHA256: "x", Status: "applied"}, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		site(i)
	}
	before := count()
	if before < 5 {
		t.Fatalf("expected at least 5 versions, have %d", before)
	}

	if resp, body := settings(url.Values{"history_keep": {"-1"}}); resp.StatusCode != 422 {
		t.Fatalf("negative retention accepted: %d\n%s", resp.StatusCode, body)
	}
	if resp, body := settings(url.Values{"history_keep": {"3"}, "history_days": {"0"}}); resp.StatusCode != 303 {
		t.Fatalf("save retention: %d\n%s", resp.StatusCode, body)
	}
	if n := count(); n != 3 {
		t.Fatalf("after setting the limit to 3: %d versions", n)
	}
	if _, err := e.st.Blob(ctx, orphan); err == nil {
		t.Error("the key of a deleted version is still stored")
	}
	site(4)
	site(5)
	if n := count(); n != 3 {
		t.Fatalf("history grew past the limit: %d versions", n)
	}

	// The page says what is kept, and the settings form shows the value.
	if _, body := e.do(t, "GET", "/history", nil, nil); !strings.Contains(body, "последние 3") {
		t.Errorf("history page does not mention the limit")
	}
	if _, body := e.do(t, "GET", "/settings", nil, nil); !strings.Contains(body, `name="history_keep" min="0" max="100000" value="3"`) {
		t.Errorf("settings page does not show the saved limit")
	}

	// Saving the form without the fields (an older client) keeps the limit.
	if resp, body := settings(nil); resp.StatusCode != 303 {
		t.Fatalf("save settings: %d\n%s", resp.StatusCode, body)
	}
	if st, _ := e.st.Settings(ctx); st.HistoryKeep != 3 {
		t.Fatalf("limit lost when the form had no retention fields: %d", st.HistoryKeep)
	}

	// Rollback to the oldest remaining version still works.
	vs, _ := e.st.Versions(ctx, 10)
	oldest := vs[len(vs)-1].ID
	if resp, body := e.do(t, "POST", fmt.Sprintf("/history/%d/rollback", oldest), url.Values{"_csrf": {csrf}}, nil); resp.StatusCode != 303 {
		t.Fatalf("rollback to #%d: %d\n%s", oldest, resp.StatusCode, body)
	}

	// The limit in days holds without any apply: the hourly pass removes
	// versions that grew old while nothing changed.
	if resp, body := settings(url.Values{"history_keep": {"0"}, "history_days": {"30"}}); resp.StatusCode != 303 {
		t.Fatalf("save retention in days: %d\n%s", resp.StatusCode, body)
	}
	have := count()
	if have < 3 {
		t.Fatalf("expected at least 3 versions, have %d", have)
	}
	vs, _ = e.st.Versions(ctx, 10)
	current := vs[0].ID
	if _, err := e.st.DB().ExecContext(ctx, "UPDATE config_versions SET created_at = created_at - INTERVAL 40 DAY"); err != nil {
		t.Fatal(err)
	}
	e.ap.PruneStored(ctx)
	vs, _ = e.st.Versions(ctx, 10)
	if len(vs) != 1 || vs[0].ID != current {
		t.Fatalf("after the pass %d versions remain, want only the current #%d", len(vs), current)
	}
}
