//go:build integration

package integration

import (
	"net/url"
	"testing"
)

// Sign-in through a real Keycloak configured as docs/sso.md says: a
// confidential client and a Group Membership mapper with the claim "groups".
func TestKeycloak(t *testing.T) {
	p := newPanel(t, "it.lan", true)
	p.site("keycloak.it.lan", "keycloak:8080", nil)
	ssoConfig(p, "https://keycloak.it.lan/realms/berth", nil)

	ssoRoles(t, p, p.base, pool(t, p.rootPEM()), func(b *browser, start page, user, password string) page {
		return b.post(start.formAction(t, `id="kc-form-login"`),
			url.Values{"username": {user}, "password": {password}, "credentialId": {""}})
	})
}
