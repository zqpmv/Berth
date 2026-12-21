package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/caddy-panel/caddy-panel/internal/apply"
	"github.com/caddy-panel/caddy-panel/internal/caddycfg"
	"github.com/caddy-panel/caddy-panel/internal/model"
)

// Site tabs beyond the main form: proxy tuning, rules, access & headers,
// advanced (Caddyfile fragment, snippets, error pages).

type siteTab struct {
	Site     model.Site
	Tab      string
	Error    string
	Fragment string // the checked Caddyfile when Caddy refused it
	Warnings []string
	Saved    bool

	// proxy
	HeaderUp, HeaderDown, HealthHeaders string
	// rules
	Rule      *model.Rule
	CondRows  []model.Cond
	Matcher   *model.NamedMatcher
	NewRule   bool
	Templates []string
	// access & headers
	RespHeaders, ReqHeaders string
	FAPresets               []string
	// advanced
	Snippets      []model.Snippet
	SnippetsText  string
	ErrorPages    []model.ErrorPage
	FragmentText  string
	CompiledJSON  string
	SiteCaddyfile string
}

func (s *Server) loadSite(w http.ResponseWriter, r *http.Request) (*model.Site, bool) {
	site, err := s.st.Site(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return nil, false
	}
	return site, true
}

func (s *Server) tabData(ctx context.Context, site model.Site, tab string) siteTab {
	d := siteTab{Site: site, Tab: tab, Templates: model.SiteTemplates}
	p := site.Opts.Proxy
	d.HeaderUp, d.HeaderDown = formatHeaderOps(p.HeaderUp), formatHeaderOps(p.HeaderDown)
	var hh []string
	for _, kv := range p.HealthHeaders {
		hh = append(hh, kv.Name+": "+kv.Value)
	}
	d.HealthHeaders = strings.Join(hh, "\n")
	d.RespHeaders, d.ReqHeaders = formatHeaderOps(site.Opts.Headers.Response), formatHeaderOps(site.Opts.Headers.Request)
	for k := range model.ForwardAuthPresets {
		d.FAPresets = append(d.FAPresets, k)
	}
	sort.Strings(d.FAPresets)
	d.Snippets, _ = s.st.Snippets(ctx)
	var uses []string
	for _, u := range site.Opts.Snippets {
		uses = append(uses, strings.TrimSpace(u.ID+" "+strings.Join(u.Args, " ")))
	}
	d.SnippetsText = strings.Join(uses, "\n")
	d.ErrorPages = append(append([]model.ErrorPage{}, site.Opts.ErrorPages...), model.ErrorPage{})
	st, _ := s.st.Settings(ctx)
	d.FragmentText = caddycfg.SiteFragment(site, d.Snippets, st.Server.Order...)
	if c := site.Opts.Compiled; c != nil && len(c.Handler) > 0 {
		d.CompiledJSON = prettyJSON(c.Handler)
	}
	return d
}

func (s *Server) renderTab(w http.ResponseWriter, r *http.Request, status int, d siteTab) {
	s.render(w, status, "site_"+d.Tab, s.page(r, "sites", d))
}

// saveSiteOpts compiles the site's fragment with Caddy, pushes the config
// and stores the site. On failure the tab is shown again with the error.
func (s *Server) saveSiteOpts(w http.ResponseWriter, r *http.Request, site model.Site, tab, comment, back string) {
	ctx := r.Context()
	d := s.tabData(ctx, site, tab)
	fail := func(err error) {
		d.Error = err.Error()
		var ce *apply.CompileError
		if errors.As(err, &ce) {
			d.Error, d.Fragment = ce.Msg, ce.Fragment
		}
		s.renderTab(w, r, http.StatusUnprocessableEntity, d)
	}
	if err := site.Validate(); err != nil {
		fail(err)
		return
	}
	snippets, _ := s.st.Snippets(ctx)
	warns, err := s.cfg.Applier.Compile(ctx, &site, snippets)
	if err != nil {
		fail(err)
		return
	}
	_, err = s.cfg.Applier.Change(ctx, s.actor(r), comment+" "+site.Name,
		func(d *model.Desired) error { d.Sites = replaceSite(d.Sites, site); return nil },
		func(ctx context.Context) error { return s.st.SaveSite(ctx, &site) })
	if err != nil {
		fail(err)
		return
	}
	s.auditLog(r, "site."+tab, site.Name, comment)
	if len(warns) > 0 {
		s.flashWarn(w, strings.Join(warns, "; "))
	}
	s.redirect(w, r, back+"?saved=1")
}

// flashWarn passes adapter warnings to the next page via a short cookie.
func (s *Server) flashWarn(w http.ResponseWriter, msg string) {
	if len(msg) > 900 {
		msg = msg[:900]
	}
	http.SetCookie(w, &http.Cookie{Name: "cp_warn", Value: strconv.Quote(msg), Path: "/", MaxAge: 30, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func takeWarn(w http.ResponseWriter, r *http.Request) []string {
	c, err := r.Cookie("cp_warn")
	if err != nil {
		return nil
	}
	http.SetCookie(w, &http.Cookie{Name: "cp_warn", Path: "/", MaxAge: -1})
	v, err := strconv.Unquote(c.Value)
	if err != nil || v == "" {
		return nil
	}
	return []string{v}
}

func (s *Server) siteTabGet(tab string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		site, ok := s.loadSite(w, r)
		if !ok {
			return
		}
		d := s.tabData(r.Context(), *site, tab)
		d.Saved = r.URL.Query().Get("saved") == "1"
		d.Warnings = takeWarn(w, r)
		if tab == "extra" {
			st, _ := s.st.Settings(r.Context())
			p, _ := s.st.PKI(r.Context())
			d.SiteCaddyfile = caddycfg.SiteCaddyfile(*site, st, p)
		}
		s.renderTab(w, r, http.StatusOK, d)
	}
}

// ---------- form helpers ----------

// parseHeaderOps reads lines "Name: value" (set), "+Name: value" (add) and
// "-Name" (delete).
func parseHeaderOps(text string) ([]model.HeaderOp, error) {
	var out []model.HeaderOp
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		op := "set"
		switch line[0] {
		case '+':
			op, line = "add", line[1:]
		case '-':
			out = append(out, model.HeaderOp{Op: "delete", Name: strings.TrimSpace(line[1:])})
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("header line %q: expected Name: value", line)
		}
		out = append(out, model.HeaderOp{Op: op, Name: strings.TrimSpace(name), Value: strings.TrimSpace(val)})
	}
	return out, nil
}

func formatHeaderOps(ops []model.HeaderOp) string {
	var lines []string
	for _, h := range ops {
		switch h.Op {
		case "add":
			lines = append(lines, "+"+h.Name+": "+h.Value)
		case "delete":
			lines = append(lines, "-"+h.Name)
		default:
			lines = append(lines, h.Name+": "+h.Value)
		}
	}
	return strings.Join(lines, "\n")
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func trimmed(r *http.Request, k string) string { return strings.TrimSpace(r.FormValue(k)) }

// ---------- proxy tab ----------

func (s *Server) siteProxySave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	if err := r.ParseMultipartForm(1 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		s.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	old := site.Opts.Proxy
	p := model.ProxyOptions{
		LBPolicy: trimmed(r, "lb_policy"), LBPolicyArg: trimmed(r, "lb_policy_arg"), LBRetries: atoi(r.FormValue("lb_retries")),
		LBTryDuration: trimmed(r, "lb_try_duration"), LBTryInterval: trimmed(r, "lb_try_interval"),
		HealthURI: trimmed(r, "health_uri"), HealthPort: atoi(r.FormValue("health_port")),
		HealthInterval: trimmed(r, "health_interval"), HealthTimeout: trimmed(r, "health_timeout"),
		HealthStatus: trimmed(r, "health_status"), HealthBody: trimmed(r, "health_body"),
		FailDuration: trimmed(r, "fail_duration"), MaxFails: atoi(r.FormValue("max_fails")),
		UnhealthyLatency: trimmed(r, "unhealthy_latency"), UnhealthyRequestCount: atoi(r.FormValue("unhealthy_request_count")),
		PassHost: r.FormValue("pass_host") == "on", TrustedProxies: splitList(r.FormValue("trusted_proxies")),
		DialTimeout: trimmed(r, "dial_timeout"), ResponseHeaderTimeout: trimmed(r, "response_header_timeout"),
		ReadTimeout: trimmed(r, "read_timeout"), WriteTimeout: trimmed(r, "write_timeout"), KeepAlive: trimmed(r, "keepalive"),
		Versions: r.Form["versions"], NoCompression: r.FormValue("no_compression") == "on",
		FlushInterval: trimmed(r, "flush_interval"), BufferRequests: r.FormValue("buffer_requests") == "on",
		BufferResponses: r.FormValue("buffer_responses") == "on", MaxBufferSize: trimmed(r, "max_buffer_size"),
		StreamTimeout: trimmed(r, "stream_timeout"), StreamCloseDelay: trimmed(r, "stream_close_delay"),
		TrustPoolPEM: old.TrustPoolPEM,
	}
	for _, c := range splitList(r.FormValue("unhealthy_status")) {
		p.UnhealthyStatus = append(p.UnhealthyStatus, atoi(c))
	}
	var err error
	if p.HeaderUp, err = parseHeaderOps(r.FormValue("header_up")); err == nil {
		p.HeaderDown, err = parseHeaderOps(r.FormValue("header_down"))
	}
	if err == nil {
		for _, line := range strings.Split(r.FormValue("health_headers"), "\n") {
			if n, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
				p.HealthHeaders = append(p.HealthHeaders, model.KV{Name: strings.TrimSpace(n), Value: strings.TrimSpace(v)})
			}
		}
	}
	if r.FormValue("trust_pool_remove") == "on" {
		p.TrustPoolPEM = ""
	}
	if err == nil {
		if f, _, ferr := r.FormFile("trust_pool"); ferr == nil {
			data, _ := io.ReadAll(io.LimitReader(f, 256<<10))
			f.Close()
			if certs, perr := parseCerts(data); perr != nil || len(certs) == 0 {
				err = fmt.Errorf("trust pool: %s", T(pickLang(r), "err.bad_pem"))
			} else if id, perr := s.cfg.Applier.PutBlob(r.Context(), "cert", "upstream CA for "+site.Name, data); perr != nil {
				err = perr
			} else {
				p.TrustPoolPEM = id
			}
		}
	}
	site.Opts.Proxy = p
	if err != nil {
		d := s.tabData(r.Context(), *site, "proxy")
		d.Error = err.Error()
		s.renderTab(w, r, http.StatusUnprocessableEntity, d)
		return
	}
	s.saveSiteOpts(w, r, *site, "proxy", "proxy options", "/sites/"+site.ID+"/proxy")
}

// ---------- rules tab ----------

func condRows(conds []model.Cond) []model.Cond {
	rows := append([]model.Cond{}, conds...)
	for len(rows) < len(conds)+2 || len(rows) < 3 {
		rows = append(rows, model.Cond{Type: "path"})
	}
	return rows
}

// parseConds reads cond_type_N / cond_name_N / cond_value_N / cond_not_N.
func parseConds(r *http.Request) []model.Cond {
	var out []model.Cond
	for i := 0; i < 20; i++ {
		k := strconv.Itoa(i)
		t, v := r.FormValue("cond_type_"+k), strings.TrimSpace(r.FormValue("cond_value_"+k))
		if v == "" {
			continue
		}
		if t == "" {
			t = "path" // a value without a type must never be dropped silently
		}
		out = append(out, model.Cond{Type: t, Name: strings.TrimSpace(r.FormValue("cond_name_" + k)), Value: v, Not: r.FormValue("cond_not_"+k) == "on"})
	}
	return out
}

func (s *Server) siteRuleForm(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	d := s.tabData(r.Context(), *site, "rule")
	if rid := r.PathValue("rid"); rid != "new" {
		i := site.Opts.Rule(rid)
		if i < 0 {
			s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
			return
		}
		rule := site.Opts.Rules[i]
		d.Rule = &rule
	} else {
		d.Rule = &model.Rule{Group: model.GroupHandle, Action: "proxy"}
		d.NewRule = true
	}
	d.CondRows = condRows(d.Rule.Conds)
	s.renderTab(w, r, http.StatusOK, d)
}

func (s *Server) siteRuleSave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	rule := model.Rule{
		ID: r.FormValue("rid"), Group: r.FormValue("group"), Comment: trimmed(r, "comment"),
		Action: r.FormValue("action"), Disabled: r.FormValue("disabled") == "on",
	}
	if m := r.FormValue("matcher"); m != "" && m != "_inline" {
		rule.Matcher = m
	} else {
		rule.Conds = parseConds(r)
	}
	if rule.Group == model.GroupHandlePath {
		rule.Matcher = ""
		rule.Conds = []model.Cond{{Type: "path", Value: trimmed(r, "path_prefix")}}
	}
	switch rule.Action {
	case "proxy":
		rule.Upstreams = strings.Join(splitList(r.FormValue("upstreams")), " ")
	case "redir":
		rule.To, rule.Code = trimmed(r, "to"), atoi(r.FormValue("redir_code"))
	case "respond", "error":
		rule.Body, rule.Code = r.FormValue("body"), atoi(r.FormValue("code"))
		rule.Body = strings.ReplaceAll(rule.Body, "\r\n", "\n")
		if rule.Action == "error" {
			rule.Body = strings.TrimSpace(strings.ReplaceAll(rule.Body, "\n", " "))
		}
	case "file_server":
		rule.Root, rule.Browse, rule.SPA = trimmed(r, "root"), r.FormValue("browse") == "on", r.FormValue("spa") == "on"
	case "php":
		rule.Root, rule.Upstreams = trimmed(r, "root"), trimmed(r, "php_upstream")
	case "rewrite":
		rule.To = trimmed(r, "rewrite_to")
	case "uri":
		rule.URIOp, rule.URIArgs = r.FormValue("uri_op"), trimmed(r, "uri_args")
	case "caddyfile":
		rule.Raw = strings.ReplaceAll(r.FormValue("raw"), "\r\n", "\n")
	}
	o := &site.Opts
	if i := o.Rule(rule.ID); i >= 0 {
		o.Rules[i] = rule
	} else {
		rule.ID = o.NewRuleID()
		o.Rules = append(o.Rules, rule)
	}
	if err := o.Validate(); err != nil {
		d := s.tabData(r.Context(), *site, "rule")
		d.Rule, d.CondRows, d.Error, d.NewRule = &rule, condRows(rule.Conds), err.Error(), r.FormValue("rid") == ""
		s.renderTab(w, r, http.StatusUnprocessableEntity, d)
		return
	}
	s.saveRulesAndReturn(w, r, *site, "rule "+rule.ID, &rule)
}

// saveRulesAndReturn saves; on a Caddy refusal the rule form is shown again.
func (s *Server) saveRulesAndReturn(w http.ResponseWriter, r *http.Request, site model.Site, comment string, rule *model.Rule) {
	if rule == nil {
		s.saveSiteOpts(w, r, site, "rules", comment, "/sites/"+site.ID+"/rules")
		return
	}
	ctx := r.Context()
	snippets, _ := s.st.Snippets(ctx)
	if _, err := s.cfg.Applier.Compile(ctx, &site, snippets); err != nil {
		d := s.tabData(ctx, site, "rule")
		d.Rule, d.CondRows, d.Error = rule, condRows(rule.Conds), err.Error()
		var ce *apply.CompileError
		if errors.As(err, &ce) {
			d.Error, d.Fragment = ce.Msg, ce.Fragment
		}
		s.renderTab(w, r, http.StatusUnprocessableEntity, d)
		return
	}
	s.saveSiteOpts(w, r, site, "rules", comment, "/sites/"+site.ID+"/rules")
}

func (s *Server) siteRuleAction(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	o := &site.Opts
	i := o.Rule(r.PathValue("rid"))
	if i < 0 {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	act := r.PathValue("act")
	switch act {
	case "delete":
		o.Rules = append(o.Rules[:i], o.Rules[i+1:]...)
	case "toggle":
		o.Rules[i].Disabled = !o.Rules[i].Disabled
	case "up":
		if i > 0 {
			o.Rules[i-1], o.Rules[i] = o.Rules[i], o.Rules[i-1]
		}
	case "down":
		if i < len(o.Rules)-1 {
			o.Rules[i+1], o.Rules[i] = o.Rules[i], o.Rules[i+1]
		}
	default:
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	s.saveSiteOpts(w, r, *site, "rules", act+" rule", "/sites/"+site.ID+"/rules")
}

func (s *Server) siteMatcherForm(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	d := s.tabData(r.Context(), *site, "matcher")
	d.Matcher = &model.NamedMatcher{}
	for _, m := range site.Opts.Matchers {
		if m.Name == r.PathValue("name") {
			m := m
			d.Matcher = &m
		}
	}
	d.CondRows = condRows(d.Matcher.Conds)
	s.renderTab(w, r, http.StatusOK, d)
}

func (s *Server) siteMatcherSave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	m := model.NamedMatcher{Name: strings.TrimPrefix(trimmed(r, "name"), "@"), Conds: parseConds(r)}
	old := r.FormValue("old")
	o := &site.Opts
	replaced := false
	for i := range o.Matchers {
		if o.Matchers[i].Name == old || (old == "" && o.Matchers[i].Name == m.Name) {
			o.Matchers[i], replaced = m, true
		}
	}
	if !replaced {
		o.Matchers = append(o.Matchers, m)
	}
	if old != "" && old != m.Name {
		for i := range o.Rules {
			if o.Rules[i].Matcher == old {
				o.Rules[i].Matcher = m.Name
			}
		}
	}
	if err := o.Validate(); err != nil {
		d := s.tabData(r.Context(), *site, "matcher")
		d.Matcher, d.CondRows, d.Error = &m, condRows(m.Conds), err.Error()
		s.renderTab(w, r, http.StatusUnprocessableEntity, d)
		return
	}
	s.saveSiteOpts(w, r, *site, "rules", "matcher @"+m.Name, "/sites/"+site.ID+"/rules")
}

func (s *Server) siteMatcherDelete(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	for _, rule := range site.Opts.Rules {
		if rule.Matcher == name {
			s.fail(w, r, http.StatusConflict, T(pickLang(r), "ru.matcher_used", name))
			return
		}
	}
	out := site.Opts.Matchers[:0]
	for _, m := range site.Opts.Matchers {
		if m.Name != name {
			out = append(out, m)
		}
	}
	site.Opts.Matchers = out
	s.saveSiteOpts(w, r, *site, "rules", "delete matcher @"+name, "/sites/"+site.ID+"/rules")
}

func (s *Server) siteTemplate(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	name := r.PathValue("tpl")
	if err := model.ApplyTemplate(site, name); err != nil {
		d := s.tabData(r.Context(), *site, "rules")
		d.Error = err.Error()
		s.renderTab(w, r, http.StatusUnprocessableEntity, d)
		return
	}
	back := "/sites/" + site.ID + "/rules"
	if strings.HasPrefix(name, "fa_") || name == "security_headers" {
		back = "/sites/" + site.ID + "/access"
	}
	tab := "rules"
	if back != "/sites/"+site.ID+"/rules" {
		tab = "access"
	}
	s.saveSiteOpts(w, r, *site, tab, "template "+name, back)
}

// ---------- access & headers tab ----------

func (s *Server) siteAccessSave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	o := &site.Opts
	var err error
	h := model.HeaderOptions{
		Security: r.FormValue("security") == "on", CSP: trimmed(r, "csp"), Encode: r.Form["encode"],
		EncodeMinimum: trimmed(r, "encode_minimum"), RequestMaxSize: trimmed(r, "request_max_size"),
	}
	if h.Response, err = parseHeaderOps(r.FormValue("resp_headers")); err == nil {
		h.Request, err = parseHeaderOps(r.FormValue("req_headers"))
	}
	o.Headers = h
	o.Access.AllowIPs = splitList(r.FormValue("allow_ips"))
	o.Access.BasicRealm = trimmed(r, "realm")

	// basic_auth: keep listed users, drop unticked, add/replace one.
	var users []model.BasicUser
	for _, u := range o.Access.BasicAuth {
		if r.FormValue("keep_"+u.Name) == "on" {
			users = append(users, u)
		}
	}
	if name, pw := trimmed(r, "ba_user"), r.FormValue("ba_password"); err == nil && name != "" {
		switch {
		case len(pw) < 8:
			err = errors.New(T(pickLang(r), "ac.pw_short"))
		case !s.cfg.Applier.CanStoreSecrets():
			err = errors.New(T(pickLang(r), "err.no_key"))
		default:
			hash, herr := bcrypt.GenerateFromPassword([]byte(pw), 12)
			if herr != nil {
				err = herr
				break
			}
			id, perr := s.cfg.Applier.PutBlob(ctx, "secret", "basic_auth "+name+" @ "+site.Name, hash)
			if perr != nil {
				err = perr
				break
			}
			out := users[:0]
			for _, u := range users {
				if u.Name != name {
					out = append(out, u)
				}
			}
			users = append(out, model.BasicUser{Name: name, HashBlob: id})
		}
	}
	o.Access.BasicAuth = users

	switch preset := r.FormValue("fa_preset"); preset {
	case "":
		o.Access.ForwardAuth = nil
	default:
		fa := model.ForwardAuth{Preset: "custom"}
		if p, ok := model.ForwardAuthPresets[preset]; ok {
			fa = p
		}
		if v := trimmed(r, "fa_upstream"); v != "" {
			fa.Upstream = v
		}
		if v := trimmed(r, "fa_uri"); v != "" {
			fa.URI = v
		}
		if v := r.FormValue("fa_copy"); strings.TrimSpace(v) != "" || preset == "custom" {
			fa.CopyHeaders = splitList(v)
		}
		o.Access.ForwardAuth = &fa
	}
	if err != nil {
		d := s.tabData(ctx, *site, "access")
		d.Error = err.Error()
		s.renderTab(w, r, http.StatusUnprocessableEntity, d)
		return
	}
	s.saveSiteOpts(w, r, *site, "access", "access & headers", "/sites/"+site.ID+"/access")
}

// ---------- advanced tab ----------

func (s *Server) siteExtraSave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	o := &site.Opts
	o.Extra = strings.TrimSpace(strings.ReplaceAll(r.FormValue("extra"), "\r\n", "\n"))
	o.Snippets = nil
	for _, line := range strings.Split(r.FormValue("snippets"), "\n") {
		f := strings.Fields(line)
		if len(f) > 0 {
			o.Snippets = append(o.Snippets, model.SnippetUse{ID: f[0], Args: f[1:]})
		}
	}
	o.ErrorPages = nil
	for i := 0; i < 20; i++ {
		k := strconv.Itoa(i)
		codes, html := strings.Join(strings.Fields(r.FormValue("ep_codes_"+k)), " "), strings.TrimSpace(r.FormValue("ep_html_"+k))
		if codes != "" && html != "" {
			o.ErrorPages = append(o.ErrorPages, model.ErrorPage{Codes: codes, HTML: strings.ReplaceAll(html, "\r\n", "\n")})
		}
	}
	known, _ := s.st.Snippets(r.Context())
	for _, u := range o.Snippets {
		found := false
		for _, k := range known {
			found = found || (k.ID == u.ID && k.Kind == model.SnippetImport)
		}
		if !found {
			d := s.tabData(r.Context(), *site, "extra")
			d.Error = T(pickLang(r), "ad.unknown_snippet", u.ID)
			s.renderTab(w, r, http.StatusUnprocessableEntity, d)
			return
		}
	}
	s.saveSiteOpts(w, r, *site, "extra", "Caddyfile fragment", "/sites/"+site.ID+"/extra")
}
