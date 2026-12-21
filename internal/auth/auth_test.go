package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordRoundTrip(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$") {
		t.Fatalf("unexpected format %s", h)
	}
	if ok, _ := VerifyPassword(h, "correct horse battery"); !ok {
		t.Fatal("password should verify")
	}
	if ok, _ := VerifyPassword(h, "wrong"); ok {
		t.Fatal("wrong password verified")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("salt not random")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewLimiter(3, time.Minute, 10*time.Minute)
	l.now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		l.Fail("1.2.3.4")
	}
	if b, _ := l.Blocked("1.2.3.4"); b {
		t.Fatal("blocked too early")
	}
	l.Fail("1.2.3.4")
	if b, _ := l.Blocked("1.2.3.4"); !b {
		t.Fatal("should be blocked")
	}
	if b, _ := l.Blocked("5.6.7.8"); b {
		t.Fatal("other IP blocked")
	}
	now = now.Add(11 * time.Minute)
	if b, _ := l.Blocked("1.2.3.4"); b {
		t.Fatal("lockout should expire")
	}
}

func TestRoles(t *testing.T) {
	if !RoleAtLeast(RoleAdmin, RoleEditor) || RoleAtLeast(RoleViewer, RoleEditor) || RoleAtLeast("bogus", RoleViewer) {
		t.Fatal("role ranking broken")
	}
}

func TestTOTP(t *testing.T) {
	// RFC 6238 appendix B, SHA-1 secret "12345678901234567890", 8 digits →
	// the last 6 digits of the published values.
	secret := []byte("12345678901234567890")
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		if got := TOTPCode(secret, time.Unix(ts, 0)); got != want {
			t.Errorf("t=%d: %s, want %s", ts, got, want)
		}
	}
	now := time.Unix(1234567890, 0)
	step, ok := VerifyTOTP(secret, "005924", now, 0)
	if !ok {
		t.Fatal("valid code refused")
	}
	if _, ok := VerifyTOTP(secret, "005924", now, step); ok {
		t.Fatal("replayed code accepted")
	}
	if _, ok := VerifyTOTP(secret, TOTPCode(secret, now.Add(-30*time.Second)), now, 0); !ok {
		t.Fatal("one step of drift refused")
	}
	if _, ok := VerifyTOTP(secret, TOTPCode(secret, now.Add(-90*time.Second)), now, 0); ok {
		t.Fatal("old code accepted")
	}
	png, err := TOTPQR(TOTPURI("Berth", "admin", NewTOTPSecret()))
	if err != nil || !pngOK(png) {
		t.Fatal("QR code does not render")
	}
	codes, hashes := NewRecoveryCodes(8)
	left, ok := UseRecoveryCode(hashes, strings.ToUpper(codes[3]))
	if !ok || len(left) != 7 {
		t.Fatal("recovery code not accepted")
	}
	if _, ok := UseRecoveryCode(left, codes[3]); ok {
		t.Fatal("recovery code used twice")
	}
}
