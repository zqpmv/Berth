package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/zqpmv/Berth/internal/auth"
	"github.com/zqpmv/Berth/internal/store"
)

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
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE " + name); _ = admin.Close() })
	s, err := store.Open(context.Background(), dsn[:strings.LastIndex(dsn, "/")+1]+name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestResetPassword(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	old, _ := auth.HashPassword("the old password")
	nu := &store.User{Username: "admin", PasswordHash: old, Role: "admin"}
	if err := st.CreateUser(ctx, nu); err != nil {
		t.Fatal(err)
	}
	id := nu.ID
	nu.Disabled, nu.TOTPEnabled, nu.TOTPSecret, nu.RecoveryCodes = true, true, []byte("sealed"), []string{"h"}
	if err := st.UpdateUser(ctx, nu); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, store.Session{ID: "sess-hash", UserID: id, CSRFToken: "csrf", ExpiresAt: time.Now().Add(time.Hour)}, "1.2.3.4", "ua"); err != nil {
		t.Fatal(err)
	}
	newPassword := func(out string) string {
		m := regexp.MustCompile(`New password for admin: (\S+)`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("no password in the output:\n%s", out)
		}
		return m[1]
	}
	check := func(pw string, want bool) {
		t.Helper()
		u, _ := st.UserByName(ctx, "admin")
		if ok, _ := auth.VerifyPassword(u.PasswordHash, pw); ok != want {
			t.Fatalf("password %q accepted = %v, want %v", pw, ok, want)
		}
	}

	var out bytes.Buffer
	// No username: the users are listed and nothing changes.
	if err := resetPassword(ctx, st, resetOpts{}, &out); err == nil || !strings.Contains(out.String(), "admin (admin) disabled, 2FA") {
		t.Fatalf("listing: %v\n%s", err, out.String())
	}
	if err := resetPassword(ctx, st, resetOpts{Username: "nobody"}, &out); err == nil {
		t.Fatal("unknown user accepted")
	}
	check("the old password", true)

	// A plain reset changes the password only, and says what still blocks sign-in.
	out.Reset()
	if err := resetPassword(ctx, st, resetOpts{Username: "admin"}, &out); err != nil {
		t.Fatal(err)
	}
	pw := newPassword(out.String())
	check("the old password", false)
	check(pw, true)
	u, _ := st.UserByName(ctx, "admin")
	if !u.TOTPEnabled || !u.Disabled {
		t.Fatal("a plain reset must not touch 2FA or the disabled flag")
	}
	if !strings.Contains(out.String(), "--disable-2fa") || !strings.Contains(out.String(), "--enable") {
		t.Fatalf("no hint about 2FA and the disabled account:\n%s", out.String())
	}
	if ss, _ := st.UserSessions(ctx, id); len(ss) != 0 {
		t.Fatalf("%d sessions survived the reset", len(ss))
	}

	out.Reset()
	if err := resetPassword(ctx, st, resetOpts{Username: "admin", Disable2FA: true, Enable: true}, &out); err != nil {
		t.Fatal(err)
	}
	if newPassword(out.String()) == pw {
		t.Fatal("the same password twice")
	}
	u, _ = st.UserByName(ctx, "admin")
	if u.TOTPEnabled || len(u.TOTPSecret) != 0 || len(u.RecoveryCodes) != 0 || u.Disabled {
		t.Fatalf("2FA or the disabled flag remained: %+v", u)
	}
	log, _ := st.AuditLog(ctx, 10)
	if len(log) != 2 || log[0].Action != "user.password_reset" || log[0].Target != "admin" || !strings.Contains(log[0].Details, "2FA disabled") {
		t.Fatalf("audit: %+v", log)
	}
}
