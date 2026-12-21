package secret

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	b, err := New([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := b.Seal([]byte("-----BEGIN EC PRIVATE KEY-----"))
	if bytes.Contains(sealed, []byte("PRIVATE")) {
		t.Fatal("plaintext leaked")
	}
	got, err := b.Open(sealed)
	if err != nil || string(got) != "-----BEGIN EC PRIVATE KEY-----" {
		t.Fatalf("open: %q %v", got, err)
	}
	other, _ := New([]byte("another key"))
	if _, err := other.Open(sealed); err == nil {
		t.Fatal("wrong key must fail")
	}
	var nilBox *Box
	if _, err := nilBox.Seal([]byte("x")); err != ErrNoKey {
		t.Fatal("nil box must refuse")
	}
}
