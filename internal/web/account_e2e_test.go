package web_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// The password form on the account page must carry every field its handler
// reads: the test fills exactly the inputs the page renders, so a field that
// exists only in the handler fails here.
func TestAccountPasswordForm(t *testing.T) {
	e := setupWith(t, nil)
	csrf := e.firstRun(t, true)

	_, page := e.do(t, "GET", "/account", nil, nil)
	start := strings.Index(page, `action="/account/password"`)
	if start < 0 {
		t.Fatal("no password form on the account page")
	}
	form := page[start:]
	form = form[:strings.Index(form, "</form>")]

	const newPW = "a brand new password"
	f := url.Values{}
	for _, m := range regexp.MustCompile(`<input type="password" name="([a-z0-9_]+)"`).FindAllStringSubmatch(form, -1) {
		if m[1] == "current_password" {
			f.Set(m[1], adminPW)
		} else {
			f.Set(m[1], newPW)
		}
	}
	f.Set("_csrf", csrf)
	if resp, body := e.do(t, "POST", "/account/password", f, nil); resp.StatusCode != 303 {
		t.Fatalf("password change with the form's own fields: %d\n%.400s", resp.StatusCode, body)
	}

	// A different repeat is still refused.
	f.Set("current_password", newPW)
	f.Set("password", "another long password")
	f.Set("password2", "another long passwore")
	if resp, _ := e.do(t, "POST", "/account/password", f, nil); resp.StatusCode != 422 {
		t.Fatalf("mismatched repeat: %d, want 422", resp.StatusCode)
	}
}
