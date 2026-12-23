//go:build integration

package integration

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Caddy pushes its metrics over OTLP to a real OpenTelemetry Collector once
// "metrics → otlp" is switched on in the panel.
func TestOTLPMetrics(t *testing.T) {
	p := newPanel(t, "it.lan", true)
	p.site("app.it.lan", "whoami:80", nil)
	web := httpsClient(pool(t, p.rootPEM()))
	eventually(t, time.Minute, "site answers", func() error {
		_, err := fetch(web, "https://app.it.lan/")
		return err
	})
	collector := func() string {
		b, _ := fetch(&http.Client{Timeout: 10 * time.Second}, "http://otel:8889/metrics")
		return b
	}

	// Nothing may arrive while the option is off.
	time.Sleep(6 * time.Second)
	if b := collector(); strings.Contains(b, "caddy_") {
		t.Fatalf("metrics reached the collector with OTLP switched off:\n%.400s", b)
	}

	p.mustForm("/server", url.Values{"metrics": {"on"}, "metrics_per_host": {"on"}, "metrics_otlp": {"on"}})
	p.inSync()

	re := regexp.MustCompile(`(?m)^caddy_http_requests_total\{[^}]*host="app\.it\.lan"[^}]*\} [1-9]`)
	var got string
	eventually(t, 90*time.Second, "caddy metrics in the collector", func() error {
		if _, err := fetch(web, "https://app.it.lan/"); err != nil {
			return err
		}
		b := collector()
		if got = re.FindString(b); got == "" {
			names := regexp.MustCompile(`(?m)^# TYPE (\S+)`).FindAllStringSubmatch(b, 12)
			return fmt.Errorf("no caddy_http_requests_total for app.it.lan; collector has %v", names)
		}
		return nil
	})
	fmt.Println("PASS  OTLP: the collector received", got)
}
