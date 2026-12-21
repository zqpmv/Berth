package backup

import (
	"bytes"
	"errors"
	"testing"
)

func TestSealOpen(t *testing.T) {
	plain := []byte("hello backups")
	if _, err := seal(plain, "short"); err == nil {
		t.Fatal("short password accepted")
	}
	data, err := seal(plain, "a long backup password")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, plain) {
		t.Fatal("plaintext visible")
	}
	got, _, err := open(data, "a long backup password")
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open: %v %q", err, got)
	}
	if _, _, err := open(data, "another long password"); !errors.Is(err, ErrPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	// Tampering with the header (authenticated data) or the body is detected.
	for _, i := range []int{len(magic) + 10, len(data) - 1} {
		bad := append([]byte(nil), data...)
		bad[i] ^= 1
		if _, _, err := open(bad, "a long backup password"); err == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
	if _, _, err := open([]byte("nope"), "x"); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestValidName(t *testing.T) {
	for name, ok := range map[string]bool{
		"berth-20261220-101010.berthbak": true, "berth-20261220-101010-auto.berthbak": true,
		"../berth-20261220-101010.berthbak": false, "x.berthbak": false, "berth-20261220-101010.berthbak/..": false,
	} {
		if ValidName(name) != ok {
			t.Errorf("%s: want %v", name, ok)
		}
	}
}
