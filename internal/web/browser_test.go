//go:build browser

// Browser E2E (playwright-go, no Node project needed):
//
//	go run github.com/mxschmitt/playwright-go/cmd/playwright install chromium
//	CADDY_BIN=... PANEL_TEST_DSN=... SCREENSHOTS_DIR=/tmp/shots go test -tags browser ./internal/web/ -run Browser
package web_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"

	"github.com/zqpmv/Berth/internal/discovery"
)

func demoContainers(bport int) []discovery.Container {
	caddyNet := map[string]string{"caddy": ""} // on the shared network, no live probing
	return []discovery.Container{
		{ID: "aaaaaaaaaaaaaaaa1", Name: "localhost", Image: "traefik/whoami:v1.10", State: "running", Status: "Up 2 hours",
			Project: "demo", Service: "whoami", Networks: map[string]string{"caddy": "127.0.0.1"},
			Labels: map[string]string{discovery.LabelSubdomain: "whoami"},
			Ports:  []discovery.Port{{Port: bport, Sources: []string{discovery.SrcExpose}}}},
		{ID: "cccccccccccccccc3", Name: "grafana", Image: "grafana/grafana:11.4", State: "running", Status: "Up 3 days", Health: "healthy",
			Project: "monitoring", Service: "grafana", Networks: caddyNet,
			Ports: []discovery.Port{{Port: 3000, Sources: []string{discovery.SrcExpose, discovery.SrcProbe}, Protocol: discovery.ProtoHTTP}}},
		{ID: "dddddddddddddddd4", Name: "prometheus", Image: "prom/prometheus:v3.1", State: "running", Status: "Up 3 days",
			Project: "monitoring", Service: "prometheus", Networks: caddyNet,
			Ports: []discovery.Port{{Port: 9090, Sources: []string{discovery.SrcExpose, discovery.SrcProbe}, Protocol: discovery.ProtoHTTP}}},
		{ID: "eeeeeeeeeeeeeeee5", Name: "unifi", Image: "jacobalberty/unifi:v9", State: "running", Status: "Up 5 days",
			Project: "network", Service: "unifi", Networks: caddyNet,
			Ports: []discovery.Port{
				{Port: 8080, Sources: []string{discovery.SrcExpose}, Protocol: discovery.ProtoHTTP},
				{Port: 8443, Sources: []string{discovery.SrcExpose, discovery.SrcPublished}, HostPort: "8443", Protocol: discovery.ProtoHTTPS},
				{Port: 3478, Sources: []string{discovery.SrcExpose}, Protocol: discovery.ProtoTCP}}},
		{ID: "ffffffffffffffff6", Name: "homeassistant", Image: "ghcr.io/home-assistant/home-assistant:stable", State: "running", Status: "Up 12 hours", Health: "starting",
			Project: "home", Service: "homeassistant", Networks: map[string]string{"host": ""},
			Ports: []discovery.Port{{Port: 8123, Sources: []string{discovery.SrcLabel}}}},
		{ID: "bbbbbbbbbbbbbbbb2", Name: "postgres", Image: "postgres:17", State: "running", Status: "Up 3 days",
			Project: "monitoring", Service: "db", Networks: map[string]string{"backend": "10.0.0.5"},
			Ports: []discovery.Port{{Port: 5432, Sources: []string{discovery.SrcExpose}, Protocol: discovery.ProtoTCP}}},
		{ID: "1111111111111117", Name: "nextcloud", Image: "nextcloud:30-apache", State: "exited", Status: "Exited (0) 2 days ago",
			Project: "cloud", Service: "app", Networks: caddyNet,
			Ports: []discovery.Port{{Port: 80, Sources: []string{discovery.SrcExpose}}}},
	}
}

func TestBrowserFlow(t *testing.T) {
	shots := os.Getenv("SCREENSHOTS_DIR")
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "whoami ok host=%s", r.Host)
	}))
	defer backend.Close()
	bport, _ := strconv.Atoi(backend.URL[strings.LastIndex(backend.URL, ":")+1:])
	e := setupWith(t, demoContainers(bport))

	pw, err := playwright.Run()
	if err != nil {
		t.Skipf("playwright not installed: %v", err)
	}
	defer pw.Stop()
	browser, err := pw.Chromium.Launch()
	if err != nil {
		t.Fatal(err)
	}
	defer browser.Close()
	ctx, _ := browser.NewContext(playwright.BrowserNewContextOptions{
		Viewport: &playwright.Size{Width: 1360, Height: 860}, Locale: playwright.String("ru-RU"),
	})
	page, _ := ctx.NewPage()
	var consoleErrors []string
	page.On("console", func(m playwright.ConsoleMessage) {
		if m.Type() == "error" {
			consoleErrors = append(consoleErrors, page.URL()+": "+m.Text())
		}
	})
	shot := func(name string) {
		if shots == "" {
			return
		}
		page.WaitForTimeout(350) // let drawer/fade animations finish
		page.Screenshot(playwright.PageScreenshotOptions{Path: playwright.String(filepath.Join(shots, name+".png"))})
	}
	waitFor := func(sel string) {
		t.Helper()
		if _, err := page.WaitForSelector(sel); err != nil {
			shot("fail")
			t.Fatalf("waiting for %s: %v", sel, err)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Code fields are CodeMirror editors; type into the editor, not the hidden textarea.
	fillCode := func(name, text string) {
		t.Helper()
		sel := "textarea[name=" + name + "] + .cm-wrap .cm-content"
		waitFor(sel)
		must(page.Fill(sel, text))
	}

	// 1. First-run wizard.
	_, err = page.Goto(e.panel.URL + "/")
	must(err)
	shot("01-setup")
	must(page.Fill("input[name=username]", "admin"))
	must(page.Fill("input[name=password]", "correct horse battery staple"))
	must(page.Fill("input[name=password2]", "correct horse battery staple"))
	must(page.Click("button.btn-primary"))
	must(page.WaitForURL(e.panel.URL + "/"))
	shot("02-overview-empty")

	// 2. Containers → Publish → Apply (≤ 3 clicks, 0–1 text input).
	_, err = page.Goto(e.panel.URL + "/containers")
	must(err)
	waitFor("text=grafana")
	shot("03-containers")
	must(page.Click("tr:has-text('traefik/whoami') button:has-text('Опубликовать')")) // click 1
	waitFor(".drawer")
	shot("04-publish-drawer")
	must(page.Click(".drawer button:has-text('Предпросмотр')"))
	waitFor(".preview")
	shot("05-publish-preview")
	must(page.Click(".drawer button[type=submit]")) // click 2
	waitFor(".success")
	shot("06-published")
	link, _ := page.TextContent(".big-link")
	if !strings.Contains(link, "https://whoami.home.lan") {
		t.Fatalf("success link = %q", link)
	}
	must(page.Click(".drawer-foot button"))

	// Publish grafana too, with defaults.
	must(page.Click("tr:has-text('grafana/grafana') button:has-text('Опубликовать')"))
	waitFor(".drawer")
	must(page.Click(".drawer button[type=submit]"))
	waitFor(".success")
	must(page.Click(".drawer-foot button"))
	page.WaitForTimeout(400)
	shot("07-containers-published")

	// 3. Sites list with live status, site page.
	_, err = page.Goto(e.panel.URL + "/sites")
	must(err)
	waitFor(".pill-green")
	shot("08-sites")
	must(page.Click("a.cell-title:has-text('localhost')"))
	waitFor("form[x-data=siteForm]")
	shot("09-site")
	must(page.Click("[role=tab][data-tab=tls]"))
	shot("10-site-tls")

	// 4. Certificate authority.
	_, err = page.Goto(e.panel.URL + "/pki")
	must(err)
	waitFor("code.fp")
	shot("11-pki")

	// 4b. Stage 3: ACME server, CA form, issuers, certificates.
	must(page.Check("#acme input[name=enabled]"))
	must(page.Fill("#acme input[name=host]", "acme.home.lan"))
	must(page.Click("#acme button.btn-primary"))
	waitFor("#acme .what")
	must(page.Click("details.clients summary"))
	must(page.Click("[data-tab=c-certbot]"))
	page.Locator("#acme").ScrollIntoViewIfNeeded()
	shot("18-acme-server")
	_, err = page.Goto(e.panel.URL + "/pki/ca/new")
	must(err)
	shot("19-ca-new")
	_, err = page.Goto(e.panel.URL + "/issuers/new?preset=stepca")
	must(err)
	_, err = page.SelectOption("select[name=challenge]", playwright.SelectOptionValues{Values: playwright.StringSlice("dns-01")})
	must(err)
	waitFor(".sub-card")
	shot("20-issuer-dns")
	_, err = page.SelectOption("select[name=challenge]", playwright.SelectOptionValues{Values: playwright.StringSlice("")})
	must(err)
	must(page.Fill("input[name=directory]", "https://acme.home.lan:1/acme/local/directory"))
	must(page.Click("button:has-text('Проверить')"))
	waitFor("#check-result .alert")
	shot("21-issuer-check")
	_, err = page.Goto(e.panel.URL + "/certs")
	must(err)
	must(page.Fill("input[name=domain]", "home.lan"))
	must(page.Click("#wildcards button.btn-primary"))
	waitFor(".wild-row")
	shot("22-certs")

	// 4c. Stage 4: load balancing, rules, access, fragment, snippets.
	// Client certificates: the one-time page offers the .p12 as a download.
	_, err = page.Goto(e.panel.URL + "/certs/clients")
	must(err)
	must(page.Fill("form[action='/certs/clients'] input[name=name]", "Ноутбук Анны"))
	must(page.Click("form[action='/certs/clients'] button"))
	waitFor("#p12-password")
	dl, err := page.ExpectDownload(func() error { return page.Click("#p12-download") })
	must(err)
	if dl.SuggestedFilename() != "client.p12" {
		t.Fatalf("download name %q", dl.SuggestedFilename())
	}
	shot("42-client-cert-issued")
	_, err = page.Goto(e.panel.URL + "/sites")
	must(err)
	must(page.Click("a.cell-title:has-text('localhost')"))
	waitFor("form[x-data=siteForm]")
	siteURL := page.URL()
	_, err = page.Goto(siteURL + "/proxy")
	must(err)
	_, err = page.SelectOption("select[name=lb_policy]", playwright.SelectOptionValues{Values: playwright.StringSlice("header")})
	must(err)
	must(page.Fill("input[name=lb_policy_arg]", "X-User"))
	must(page.Fill("textarea[name=header_up]", "X-Real-IP: {remote_host}"))
	must(page.Click("button.btn-primary"))
	waitFor(".alert-ok")
	shot("23-proxy")
	_, err = page.Goto(siteURL + "/rules/new")
	must(err)
	must(page.Fill("input[name=cond_value_0]", "/api/*"))
	_, err = page.SelectOption("select[name=action]", playwright.SelectOptionValues{Values: playwright.StringSlice("respond")})
	must(err)
	must(page.Fill("input[name=code]", "200"))
	must(page.Fill("textarea[name=body]", "api is up"))
	shot("24-rule-form")
	must(page.Click("button.btn-primary"))
	waitFor("table.rules")
	shot("25-rules")
	_, err = page.Goto(siteURL + "/access")
	must(err)
	_, err = page.SelectOption("select[name=fa_preset]", playwright.SelectOptionValues{Values: playwright.StringSlice("authelia")})
	must(err)
	must(page.Fill("input[name=ba_user]", "bob"))
	shot("26-access")
	_, err = page.Goto(siteURL + "/extra")
	must(err)
	fillCode("extra", "root * /data/caddy\nfile_server")
	must(page.Click("button.btn-primary"))
	waitFor(".alert-error")
	shot("27-extra-refused")
	_, err = page.Goto(e.panel.URL + "/snippets/new")
	must(err)
	must(page.Fill("input[name=id]", "no-index"))
	fillCode("body", "header X-Robots-Tag \"noindex, nofollow\"")
	must(page.Click("button.btn-primary"))
	waitFor("table.table code")
	shot("28-snippets")
	_, err = page.Goto(e.panel.URL + "/settings/raw")
	must(err)
	shot("29-raw-apps")

	// Stage 5: access log, server options, logs, metrics, import.
	_, err = page.Goto(siteURL + "/logs")
	must(err)
	must(page.Check("input[name=log_enabled]"))
	must(page.Fill("input[name=skip_paths]", "/health"))
	must(page.Fill("input[name=lf_field_0]", "request>headers>Authorization"))
	_, err = page.SelectOption("select[name=lf_op_0]", playwright.SelectOptionValues{Values: playwright.StringSlice("delete")})
	must(err)
	must(page.Click("button.btn-primary"))
	waitFor(".alert-ok")
	_, err = page.Goto(e.panel.URL + "/server")
	must(err)
	must(page.Check("input[name=metrics]"))
	must(page.Check("input[name=metrics_per_host]"))
	must(page.Click("button.btn-primary"))
	waitFor(".alert-ok")
	shot("30-server")
	// The section list sits to the right of the form, stays in view while
	// scrolling and marks the section being read.
	must(page.Click("nav[data-toc] a[href='#tls']"))
	waitFor("nav[data-toc] a[href='#tls'][aria-current=location]")
	tocBox, _ := page.Locator("nav[data-toc]").BoundingBox()
	formBox, _ := page.Locator("form[action='/server']").BoundingBox()
	if tocBox == nil || formBox == nil || tocBox.X < formBox.X+formBox.Width || tocBox.Y < 0 || tocBox.Y > 200 {
		t.Fatalf("section list is not a column on the right that stays in view: list %+v, form %+v", tocBox, formBox)
	}
	if y, _ := page.Evaluate("window.scrollY"); fmt.Sprint(y) == "0" {
		t.Fatal("a click in the section list did not scroll the page")
	}
	shot("43-server-sections")
	// Settings has the same list.
	if _, err := page.Goto(e.panel.URL + "/settings"); err != nil {
		t.Fatal(err)
	}
	must(page.Click("nav[data-toc] a[href='#domains']"))
	waitFor("nav[data-toc] a[href='#domains'][aria-current=location]")
	tocBox, _ = page.Locator("nav[data-toc]").BoundingBox()
	formBox, _ = page.Locator("form[action='/settings']").BoundingBox()
	if tocBox == nil || formBox == nil || tocBox.X < formBox.X+formBox.Width || tocBox.Y < 0 || tocBox.Y > 200 {
		t.Fatalf("settings: section list is not a column on the right that stays in view: list %+v, form %+v", tocBox, formBox)
	}
	shot("44-settings-sections")
	sites, _ := e.st.Sites(context.Background())
	for _, x := range sites {
		if x.Opts.Log.Enabled {
			hc := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: x.Hosts[0]},
				DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, n, "127.0.0.1:"+strconv.Itoa(e.httpsPort))
				}}}
			for _, p := range []string{"/", "/api/status", "/missing", "/health", "/"} {
				if r, err := hc.Get("https://" + x.Hosts[0] + p); err == nil {
					r.Body.Close()
				}
			}
		}
	}
	page.WaitForTimeout(400)
	_, err = page.Goto(siteURL + "/logs")
	must(err)
	shot("31-site-logs")
	_, err = page.Goto(e.panel.URL + "/logs")
	must(err)
	shot("32-logs")
	_, err = page.Goto(e.panel.URL + "/metrics")
	must(err)
	shot("33-metrics")
	_, err = page.Goto(e.panel.URL + "/import")
	must(err)
	fillCode("caddyfile", "{\n\temail ops@example.com\n}\n\n(sec) {\n\theader X-Frame-Options DENY\n}\n\nwiki.home.lan {\n\ttls internal\n\treverse_proxy wiki:8080\n}\n\nblog.home.lan {\n\timport sec\n\tencode zstd gzip\n\treverse_proxy blog:2368\n}\n\n:8081 {\n\trespond ok\n}\n")
	must(page.Click("button[name=apply][value='0']"))
	waitFor("td:has-text('wiki.home.lan')")
	shot("34-import")

	// Stage 6: users, 2FA, tokens, SSO, backups, API docs, code editor.
	_, err = page.Goto(e.panel.URL + "/users")
	must(err)
	must(page.Fill("input[name=username]", "maria"))
	must(page.Fill("form[action='/users'] input[name=password]", "maria's long password"))
	_, err = page.SelectOption("form[action='/users'] select[name=role]", playwright.SelectOptionValues{Values: playwright.StringSlice("editor")})
	must(err)
	must(page.Click("form[action='/users'] button.btn-primary"))
	waitFor("text=maria")
	shot("35-users")
	// The row menu hangs below the table; the table must not clip it. The
	// last row is the hard case: its menu has no row below to fall on.
	must(page.Locator("details.menu > summary").Last().Click())
	clipped, err := page.Evaluate(`() => {
		const b = document.querySelector("details.menu[open] .menu-body").getBoundingClientRect();
		const hit = (x, y) => { const el = document.elementFromPoint(x, y); return el && el.closest(".menu-body"); };
		return !(hit(b.left + 4, b.top + 4) && hit(b.right - 4, b.bottom - 4));
	}`)
	must(err)
	if clipped == true {
		shot("fail")
		t.Fatal("the row menu on the users page is clipped by the table")
	}
	shot("45-users-menu")
	_, err = page.Goto(e.panel.URL + "/account")
	must(err)
	must(page.Click("form[action='/account/2fa/start'] button"))
	waitFor("img.qr")
	page.WaitForTimeout(300)
	shot("36-account-2fa")
	must(page.Fill("form[action='/account/tokens'] input[name=name]", "ci-deploy"))
	must(page.Click("form[action='/account/tokens'] button"))
	waitFor("#new-token")
	shot("37-token-created")
	_, err = page.Goto(e.panel.URL + "/settings/oidc")
	must(err)
	must(page.Fill("input[name=issuer]", "https://auth.home.lan/application/o/berth/"))
	must(page.Fill("input[name=client_id]", "berth"))
	must(page.Fill("input[name=admin_groups]", "berth-admins"))
	shot("38-oidc")
	_, err = page.Goto(e.panel.URL + "/backups")
	must(err)
	must(page.Fill("#create input[name=password]", "backup passphrase 2026"))
	must(page.Click("#create button[name=download][value='0']"))
	waitFor("td.mono")
	shot("39-backups")
	_, err = page.Goto(e.panel.URL + "/api/docs")
	must(err)
	shot("40-api-docs")
	_, err = page.Goto(siteURL + "/extra")
	must(err)
	fillCode("extra", "@api path /api/*\nheader @api Cache-Control no-store\nrev")
	page.Keyboard().Press("Control+Space")
	waitFor(".cm-tooltip-autocomplete")
	shot("41-editor")
	page.Keyboard().Press("Escape")

	// 5. History + rollback.
	_, err = page.Goto(e.panel.URL + "/history")
	must(err)
	shot("12-history")
	_, err = page.Goto(e.panel.URL + "/")
	must(err)
	shot("13-overview")
	_, err = page.Goto(e.panel.URL + "/settings")
	must(err)
	shot("14-settings")

	// 6. Dark theme and mobile layout.
	must(page.Click("[data-theme-toggle]")) // auto → light
	must(page.Click("[data-theme-toggle]")) // light → dark
	_, err = page.Goto(e.panel.URL + "/containers")
	must(err)
	waitFor("text=grafana")
	shot("15-containers-dark")
	must(page.Click("tr:has-text('unifi') button:has-text('Опубликовать')"))
	waitFor(".drawer")
	shot("16-drawer-dark-https")
	page.Keyboard().Press("Escape")
	page.SetViewportSize(390, 844)
	_, err = page.Goto(e.panel.URL + "/sites")
	must(err)
	page.WaitForTimeout(500)
	shot("17-mobile-sites")

	// 7. Layout audit: every page at four widths, with each tab shown and
	// each collapsed block and row menu opened. Nothing may stick out of the
	// viewport or of its card, and nothing that pops up may be clipped.
	var lastVersion string
	if vs, _ := e.st.Versions(context.Background(), 1); len(vs) > 0 {
		lastVersion = fmt.Sprintf("/history/%d", vs[0].ID)
	}
	sitePath := strings.TrimPrefix(siteURL, e.panel.URL)
	auditPages := []string{"/", "/containers", "/sites", "/sites/new", sitePath, sitePath + "/proxy", sitePath + "/rules", sitePath + "/rules/new",
		sitePath + "/access", sitePath + "/extra", sitePath + "/logs", "/snippets", "/snippets/new", "/modules", "/server", "/logs", "/metrics",
		"/import", "/pki", "/pki/ca/new", "/issuers", "/issuers/new", "/certs", "/certs/clients", "/history", lastVersion, "/settings",
		"/settings/raw", "/settings/oidc", "/users", "/account", "/backups", "/audit", "/api/docs"}
	var layout []string
	for _, width := range []int{1360, 1024, 820, 390} {
		page.SetViewportSize(width, 860)
		for _, path := range auditPages {
			if path == "" {
				continue
			}
			if _, err := page.Goto(e.panel.URL + path); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			page.WaitForTimeout(150)
			found, err := page.Evaluate(layoutAuditJS)
			must(err)
			list, _ := found.([]any)
			for _, f := range list {
				layout = append(layout, fmt.Sprintf("%4d  %-28s %v", width, path, f))
			}
			if (len(list) > 0 || os.Getenv("LAYOUT_SHOTS") != "") && shots != "" {
				page.Screenshot(playwright.PageScreenshotOptions{FullPage: playwright.Bool(true),
					Path: playwright.String(filepath.Join(shots, fmt.Sprintf("layout-%d-%s.png", width, strings.Trim(strings.ReplaceAll(path, "/", "_"), "_"))))})
			}
		}
	}
	if len(layout) > 0 {
		t.Errorf("%d layout problems:\n%s", len(layout), strings.Join(layout, "\n"))
	}

	// The refused fragment (step 27) answers 422 on purpose.
	var real []string
	for _, m := range consoleErrors {
		if !strings.Contains(m, "status of 422") {
			real = append(real, m)
		}
	}
	consoleErrors = real
	if len(consoleErrors) > 0 {
		t.Fatalf("browser console errors: %v", consoleErrors)
	}
}

// layoutAuditJS returns the layout problems of the page it runs in.
const layoutAuditJS = `() => {
	const out = new Set();
	const vw = document.documentElement.clientWidth;
	const main = document.querySelector("main");
	if (!main) return [];
	const label = el => {
		let s = el.tagName.toLowerCase() + (el.id ? "#" + el.id : "") + (el.className && el.className.baseVal === undefined ? "." + String(el.className).trim().split(/\s+/).join(".") : "");
		if (el.name) s += "[name=" + el.name + "]";
		const txt = (el.innerText || "").trim().replace(/\s+/g, " ").slice(0, 30);
		return txt ? s + " “" + txt + "”" : s;
	};
	// An ancestor that scrolls sideways is allowed to hold wide content.
	const scrollsX = el => {
		// An absolutely positioned element escapes a scrolling ancestor
		// unless that ancestor (or something inside it) is its containing block.
		let escapes = false;
		for (let p = el; p && p !== document.body; p = p.parentElement) {
			const st = getComputedStyle(p);
			if (p !== el) {
				if (/(auto|scroll)/.test(st.overflowX) && !escapes) return true;
				if (st.position !== "static") escapes = false;
			}
			if (st.position === "absolute") escapes = true;
			if (st.position === "fixed") return false;
		}
		return false;
	};
	const visible = el => {
		const r = el.getBoundingClientRect();
		return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden" && !el.closest(".sr-only");
	};
	const measure = where => {
		if (document.documentElement.scrollWidth > vw + 1) {
			// Name the widest offenders, hidden ones included: they widen the page too.
			const wide = [...document.body.querySelectorAll("*")].filter(el => !el.closest(".skip") && !scrollsX(el) && el.getBoundingClientRect().right > vw + 1)
				.filter((el, _, all) => !all.some(o => o !== el && el.contains(o))).slice(0, 3).map(label);
			out.add(where + "the page scrolls sideways (" + document.documentElement.scrollWidth + " > " + vw + "): " + wide.join("; "));
		}
		for (const el of document.body.querySelectorAll("*")) {
			if (!visible(el) || el.closest("svg") && el.tagName !== "svg" || el.closest(".skip")) continue;
			const r = el.getBoundingClientRect();
			const pos = getComputedStyle(el).position;
			if (r.right > vw + 1 && !scrollsX(el)) { out.add(where + "beyond the viewport: " + label(el)); continue; }
			if (r.left < -1 && main.contains(el) && !scrollsX(el)) { out.add(where + "cut off on the left: " + label(el)); continue; }
			const box = main.contains(el) && el.parentElement && el.parentElement.closest(".card, .drawer, .alert, form");
			if (box && pos !== "absolute" && pos !== "fixed" && !el.closest(".menu-body") && !scrollsX(el)) {
				const b = box.getBoundingClientRect();
				if (r.right > b.right + 1 || r.left < b.left - 1) out.add(where + "sticks out of its box: " + label(el));
			}
		}
	};
	// Something that pops up must be reachable at its corners.
	const clipped = el => {
		const r = el.getBoundingClientRect();
		if (r.bottom > window.innerHeight || r.top < 0) el.scrollIntoView({block: "center"});
		const q = el.getBoundingClientRect();
		const hit = (x, y) => { const h = document.elementFromPoint(x, y); return h && el.contains(h); };
		return !(hit(q.left + 6, q.top + 6) && hit(q.right - 6, q.bottom - 6));
	};
	const pass = where => {
		for (const d of main.querySelectorAll("details:not(.menu)")) if (visible(d)) d.open = true;
		measure(where);
		for (const d of main.querySelectorAll("details.menu")) {
			if (!visible(d)) continue;
			d.open = true;
			const body = d.querySelector(".menu-body");
			if (body && clipped(body)) out.add(where + "menu is clipped: " + label(d.closest("tr") || d));
			d.open = false;
		}
	};
	const tabs = [...main.querySelectorAll("[role=tab]")].filter(visible);
	if (tabs.length === 0) pass("");
	for (const tab of tabs) { tab.click(); pass("tab " + (tab.innerText || "").trim() + ": "); }
	return [...out].slice(0, 12);
}`
