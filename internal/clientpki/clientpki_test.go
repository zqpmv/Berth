package clientpki

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func TestIssue(t *testing.T) {
	now := time.Now()
	caPEM, caKey, err := NewCA(now)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ParseCert(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.IsCA || !ca.MaxPathLenZero || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatalf("authority: IsCA %v, MaxPathLenZero %v, usage %v", ca.IsCA, ca.MaxPathLenZero, ca.KeyUsage)
	}

	is, err := Issue(caPEM, caKey, "Anna laptop", 30, now)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	// Valid for client authentication and for nothing else.
	if _, err := is.Cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("client auth: %v", err)
	}
	if _, err := is.Cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("the client certificate is accepted as a server certificate")
	}
	if is.Cert.IsCA {
		t.Fatal("the client certificate is an authority")
	}
	if d := is.Cert.NotAfter.Sub(now); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("validity %v, want 30 days", d)
	}
	if !strings.Contains(is.KeyPEM, "PRIVATE KEY") || is.Serial == "" {
		t.Fatal("no key or serial")
	}

	p12, err := is.P12("pass-word")
	if err != nil {
		t.Fatal(err)
	}
	if _, cert, chain, err := pkcs12.DecodeChain(p12, "pass-word"); err != nil || !cert.Equal(is.Cert) || len(chain) != 1 {
		t.Fatalf("p12: %v", err)
	}
	if _, _, _, err := pkcs12.DecodeChain(p12, "wrong"); err == nil {
		t.Fatal("the .p12 opens with a wrong password")
	}

	// Two certificates never share a serial.
	other, _ := Issue(caPEM, caKey, "bob", 1, now)
	if other.Serial == is.Serial {
		t.Fatal("serials repeat")
	}
	// A certificate does not outlive its authority.
	late, err := Issue(caPEM, caKey, "late", MaxDays, ca.NotAfter.Add(-24*time.Hour))
	if err != nil || late.Cert.NotAfter.After(ca.NotAfter) {
		t.Fatalf("validity beyond the authority: %v %v", late.Cert.NotAfter, err)
	}
	if _, err := Issue(caPEM, caKey, "x", 1, ca.NotAfter.Add(time.Hour)); err == nil {
		t.Fatal("an expired authority issued a certificate")
	}
	for _, bad := range []string{"", " lead", "trail ", "-dash", "a/b", "a\nb", strings.Repeat("x", 65), "<b>"} {
		if _, err := Issue(caPEM, caKey, bad, 30, now); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
	for _, days := range []int{0, -1, MaxDays + 1} {
		if _, err := Issue(caPEM, caKey, "ok", days, now); err == nil {
			t.Errorf("%d days accepted", days)
		}
	}
	for _, good := range []string{"a", "Ноутбук Анны", "anna@example.com", "srv-01.lan"} {
		if _, err := Issue(caPEM, caKey, good, 30, now); err != nil {
			t.Errorf("name %q: %v", good, err)
		}
	}
}
