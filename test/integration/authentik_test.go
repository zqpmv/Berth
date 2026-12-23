//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// akFlow drives one Authentik flow through its executor API, the way the
// flow's single-page app does, and returns where the flow sends the browser.
func akFlow(t *testing.T, b *browser, at page, answers map[string]obj) string {
	t.Helper()
	const base = "https://authentik.it.lan"
	parts := strings.Split(strings.Trim(at.url.Path, "/"), "/") // if/flow/<slug>
	if len(parts) != 3 || parts[0] != "if" || parts[1] != "flow" {
		t.Fatalf("not an Authentik flow page: %s (%d)", at.url, at.code)
	}
	exec := base + "/api/v3/flows/executor/" + parts[2] + "/?query=" + url.QueryEscape(at.url.RawQuery)
	pg := b.get(exec)
	for i := 0; i < 12; i++ {
		var ch struct {
			Component string `json:"component"`
			To        string `json:"to"`
		}
		if err := json.Unmarshal([]byte(pg.body), &ch); err != nil {
			t.Fatalf("flow %s: %d %.300s", parts[2], pg.code, pg.body)
		}
		if ch.Component == "xak-flow-redirect" {
			u, _ := at.url.Parse(ch.To)
			return u.String()
		}
		ans, ok := answers[ch.Component]
		if !ok {
			t.Fatalf("flow %s: unexpected stage %s: %.400s", parts[2], ch.Component, pg.body)
		}
		ans["component"] = ch.Component
		in, _ := json.Marshal(ans)
		req, _ := http.NewRequest("POST", exec, bytes.NewReader(in))
		req.Header.Set("Content-Type", "application/json")
		pg = b.do(req)
	}
	t.Fatalf("flow %s did not finish", parts[2])
	return ""
}

// Sign-in through a real Authentik with the provider from docs/sso.md.
func TestAuthentik(t *testing.T) {
	p := newPanel(t, "it.lan", true)
	p.site("authentik.it.lan", "authentik:9000", nil)
	ssoConfig(p, "https://authentik.it.lan/application/o/berth/", nil)

	ssoRoles(t, p, p.base, pool(t, p.rootPEM()), func(b *browser, start page, user, password string) page {
		next := akFlow(t, b, start, map[string]obj{
			"ak-stage-identification": {"uid_field": user},
			"ak-stage-password":       {"password": password},
		})
		// Back at the authorization endpoint, now signed in; the implicit
		// consent flow then hands the browser its redirect to the panel.
		pg := b.get(next)
		if strings.HasPrefix(pg.url.Path, "/if/flow/") {
			pg = b.get(akFlow(t, b, pg, nil))
		}
		return pg
	})
}
