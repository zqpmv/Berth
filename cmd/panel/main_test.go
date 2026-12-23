package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthURL(t *testing.T) {
	for addr, want := range map[string]string{
		":8080":          "http://127.0.0.1:8080/healthz",
		"0.0.0.0:9000":   "http://127.0.0.1:9000/healthz",
		"[::]:8080":      "http://127.0.0.1:8080/healthz",
		"127.0.0.1:8081": "http://127.0.0.1:8081/healthz",
		"10.1.2.3:80":    "http://10.1.2.3:80/healthz",
		"nonsense":       "http://127.0.0.1:8080/healthz",
	} {
		if got := healthURL(addr); got != want {
			t.Errorf("healthURL(%q) = %q, want %q", addr, got, want)
		}
	}
}

func TestHealthcheck(t *testing.T) {
	healthy := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		if !healthy {
			http.Error(w, "db: connection refused", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	if err := healthcheck(srv.URL + "/healthz"); err != nil {
		t.Fatalf("healthy panel reported as unhealthy: %v", err)
	}
	healthy = false
	if err := healthcheck(srv.URL + "/healthz"); err == nil || !strings.Contains(err.Error(), "db: connection refused") {
		t.Fatalf("a panel without its database must be unhealthy, with the reason: %v", err)
	}
	srv.Close()
	if err := healthcheck(srv.URL + "/healthz"); err == nil {
		t.Fatal("a stopped panel must be unhealthy")
	}
}

func TestParseReset(t *testing.T) {
	o, err := parseReset([]string{"--disable-2fa", "admin", "--enable"})
	if err != nil || o.Username != "admin" || !o.Disable2FA || !o.Enable {
		t.Fatalf("parse: %+v %v", o, err)
	}
	if _, err := parseReset([]string{"a", "b"}); err == nil {
		t.Error("two usernames accepted")
	}
	if _, err := parseReset([]string{"--force"}); err == nil {
		t.Error("unknown option accepted")
	}
}
