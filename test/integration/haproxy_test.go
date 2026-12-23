//go:build integration

package integration

import (
	"fmt"
	"net/url"
	"regexp"
	"testing"
	"time"
)

// A real HAProxy in TCP mode sends PROXY protocol v2 to Caddy. With the
// listener wrapper enabled on the Server page, the backend must see the
// address of the original client, not HAProxy's.
func TestHAProxyProxyProtocol(t *testing.T) {
	p := newPanel(t, "it.lan", true)
	p.site("app.it.lan", "whoami:80", nil)
	me := myIP(t)
	web := httpsClient(pool(t, p.rootPEM()))

	// Without the wrapper Caddy cannot read what HAProxy sends.
	time.Sleep(3 * time.Second)
	if b, err := fetch(web, "https://app.it.lan/"); err == nil {
		t.Fatalf("PROXY protocol is off in Caddy, yet the request through HAProxy worked: %.200s", b)
	}

	p.mustForm("/server", url.Values{
		"https_proxy_protocol": {"on"}, "https_pp_timeout": {"5s"}, "https_pp_allow": {"10.89.77.20/32"},
	})
	p.inSync()

	var out string
	eventually(t, time.Minute, "request through HAProxy", func() (err error) {
		out, err = fetch(web, "https://app.it.lan/")
		return err
	})
	if !regexp.MustCompile(`(?m)^X-Forwarded-For: ` + regexp.QuoteMeta(me) + `\r?$`).MatchString(out) {
		t.Fatalf("backend did not see the client address %s:\n%s", me, out)
	}
	fmt.Println("PASS  PROXY protocol v2 from HAProxy: backend sees", me)
}
