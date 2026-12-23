//go:build integration

package integration

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const echDir = "/caddy-data/caddy/ech/configs"

// echConfigList reads the ECH config list Caddy generated: the bytes a DNS
// HTTPS record would carry in its "ech" parameter.
func echConfigList() ([]byte, error) {
	var found []string
	err := filepath.WalkDir(echDir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			found = append(found, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, f := range found {
		if strings.HasSuffix(f, ".bin") && !strings.Contains(filepath.Base(f), "key") {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			// Storage holds one ECHConfig; a client wants an ECHConfigList,
			// which is the same bytes behind a 2-byte length.
			return append([]byte{byte(len(b) >> 8), byte(len(b))}, b...), nil
		}
	}
	return nil, fmt.Errorf("no ECH config in %s: %v", echDir, found)
}

// With "ech <public name>" set on the Server page, a real ECH client hides
// the site name behind the public name and Caddy accepts the handshake.
func TestECH(t *testing.T) {
	p := newPanel(t, "it.lan", true)
	p.site("secret.it.lan", "whoami:80", nil)
	roots := pool(t, p.rootPEM())
	eventually(t, time.Minute, "site answers", func() error {
		_, err := fetch(httpsClient(roots), "https://secret.it.lan/")
		return err
	})

	p.mustForm("/server", url.Values{"ech": {"ech.it.lan"}})
	p.inSync()

	var list []byte
	eventually(t, time.Minute, "ECH config in Caddy's storage", func() (err error) {
		list, err = echConfigList()
		return err
	})

	dial := func(list []byte) (tls.ConnectionState, string, error) {
		cfg := &tls.Config{RootCAs: roots, ServerName: "secret.it.lan", MinVersion: tls.VersionTLS13,
			EncryptedClientHelloConfigList: list, NextProtos: []string{"http/1.1"}}
		c, err := tls.Dial("tcp", "caddy:443", cfg)
		if err != nil {
			return tls.ConnectionState{}, "", err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		req, _ := http.NewRequest("GET", "https://secret.it.lan/", nil)
		req.Header.Set("Connection", "close")
		if err := req.Write(c); err != nil {
			return c.ConnectionState(), "", err
		}
		b, err := io.ReadAll(c)
		return c.ConnectionState(), string(b), err
	}

	var cs tls.ConnectionState
	var out string
	eventually(t, time.Minute, "ECH handshake", func() (err error) {
		cs, out, err = dial(list)
		return err
	})
	if !cs.ECHAccepted {
		t.Fatal("the handshake worked, but Caddy did not accept ECH")
	}
	if !strings.Contains(out, "Host: secret.it.lan") {
		t.Fatalf("the hidden site did not answer over ECH:\n%.300s", out)
	}

	// A client holding a stale key must be told so and handed the current
	// config. Caddy does that over a handshake for the public name, so it
	// needs a certificate for ech.it.lan — from the local CA: the network
	// is offline. Byte 20 of the list is inside the HPKE public key.
	stale := append([]byte(nil), list...)
	stale[20] ^= 0xff
	eventually(t, time.Minute, "rejection of a stale ECH key with retry configs", func() error {
		_, _, err := dial(stale)
		var rej *tls.ECHRejectionError
		switch {
		case err == nil:
			t.Fatal("a wrong ECH key was accepted")
		case !errors.As(err, &rej):
			return fmt.Errorf("want an ECH rejection, got: %w", err)
		case len(rej.RetryConfigList) == 0:
			return errors.New("ECH was rejected without retry configs")
		}
		cs, _, err = dial(rej.RetryConfigList)
		if err != nil || !cs.ECHAccepted {
			return fmt.Errorf("retry configs do not work: accepted=%v err=%v", cs.ECHAccepted, err)
		}
		return nil
	})
	fmt.Println("PASS  ECH accepted for secret.it.lan behind ech.it.lan; a stale key is rejected with working retry configs")
}
