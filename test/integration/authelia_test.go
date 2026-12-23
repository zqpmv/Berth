//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

// Sign-in through a real Authelia. It keeps groups and the user name out of
// the ID token, so this also proves the panel's UserInfo fallback.
func TestAuthelia(t *testing.T) {
	p := newPanel(t, "it.lan", true)
	p.site("auth.it.lan", "authelia:9091", nil)
	p.site("panel.it.lan", "panel:8080", nil)
	const base = "https://panel.it.lan"
	ssoConfig(p, "https://auth.it.lan", url.Values{"scopes": {"openid profile email groups"}, "panel_url": {base}})

	ssoRoles(t, p, base, pool(t, p.rootPEM()), func(b *browser, start page, user, password string) page {
		// Authelia's portal is a single-page app: sign in through its API,
		// then return to the authorization request it interrupted.
		authorize := b.lastVisited("/api/oidc/authorization")
		q := start.url.Query()
		in, _ := json.Marshal(obj{"username": user, "password": password, "keepMeLoggedIn": false,
			"targetURL": "", "requestMethod": "GET",
			"flow": q.Get("flow"), "flowID": q.Get("flow_id"), "subflow": q.Get("subflow"),
			"workflow": q.Get("workflow"), "workflowID": q.Get("workflow_id")})
		req, _ := http.NewRequest("POST", "https://auth.it.lan/api/firstfactor", bytes.NewReader(in))
		req.Header.Set("Content-Type", "application/json")
		pg := b.do(req)
		var out struct {
			Status string `json:"status"`
			Data   struct {
				Redirect string `json:"redirect"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(pg.body), &out); err != nil || out.Status != "OK" {
			t.Fatalf("%s: Authelia first factor: %d %.300s (portal: %s)", user, pg.code, pg.body, start.url)
		}
		if out.Data.Redirect != "" {
			return b.get(out.Data.Redirect)
		}
		return b.get(authorize)
	})
}
