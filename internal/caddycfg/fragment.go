package caddycfg

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/caddy-panel/caddy-panel/internal/model"
)

// A site's rules, directives, snippets and raw Caddyfile are rendered as one
// Caddyfile ("the fragment") for a placeholder host, adapted by Caddy
// (POST /adapt or `caddy adapt`) and the resulting handlers are stored in
// the site (model.Compiled). This keeps Caddy's own semantics for every
// directive and keeps Build a pure function of the model.

// FragmentHost is the placeholder site address in fragments.
const FragmentHost = "cp-fragment.invalid"

// SecretRef is how a fragment refers to a secret blob; Build replaces it.
func SecretRef(blobID string) string { return "cp-secret:" + blobID }

var secretRefRe = regexp.MustCompile(`cp-secret:[0-9a-f-]{8,36}`)

// SecurityHeaders is the "security headers" template.
var SecurityHeaders = []model.HeaderOp{
	{Op: "set", Name: "Strict-Transport-Security", Value: "max-age=31536000; includeSubDomains"},
	{Op: "set", Name: "X-Content-Type-Options", Value: "nosniff"},
	{Op: "set", Name: "Referrer-Policy", Value: "strict-origin-when-cross-origin"},
	{Op: "set", Name: "X-Frame-Options", Value: "SAMEORIGIN"},
	{Op: "delete", Name: "Server"},
}

// SiteFragment renders the fragment, or "" when the site needs none.
// Snippets are all snippets of the panel; only used ones are emitted, plus
// every named route (invoke may appear anywhere).
func SiteFragment(s model.Site, snippets []model.Snippet, order ...string) string {
	o := s.Opts
	if !o.HasFragment() {
		return ""
	}
	var b strings.Builder
	if len(order) > 0 {
		// The `order` global option (Server page) for plugin directives.
		b.WriteString("{\n")
		for _, l := range order {
			fmt.Fprintf(&b, "\torder %s\n", l)
		}
		b.WriteString("}\n")
	}
	used := map[string]bool{}
	for _, u := range o.Snippets {
		used[u.ID] = true
	}
	for _, sn := range snippets {
		switch {
		case sn.Kind == model.SnippetRoute:
			fmt.Fprintf(&b, "&(%s) {\n%s\n}\n", sn.ID, indent(strings.TrimSpace(sn.Body), "\t"))
		case used[sn.ID] || referencesImport(o, sn.ID):
			fmt.Fprintf(&b, "(%s) {\n%s\n}\n", sn.ID, indent(strings.TrimSpace(sn.Body), "\t"))
		}
	}
	fmt.Fprintf(&b, "http://%s {\n", FragmentHost)
	b.WriteString(fragmentBody(s))
	b.WriteString("}\n")
	return b.String()
}

// ServerErrorSite is the pseudo-site whose fragment holds the default error
// pages of the Server page (compiled like a site, only handle_errors).
func ServerErrorSite(o model.ServerOptions) model.Site {
	return model.Site{ID: "server", Name: "server", Opts: model.SiteOptions{ErrorPages: o.ErrorPages}}
}

// referencesImport reports whether raw text in the site imports name.
func referencesImport(o model.SiteOptions, name string) bool {
	re := regexp.MustCompile(`(?m)^\s*import\s+` + regexp.QuoteMeta(name) + `(\s|$)`)
	if re.MatchString(o.Extra) {
		return true
	}
	for _, r := range o.Rules {
		if re.MatchString(r.Raw) {
			return true
		}
	}
	return false
}

// FragmentBody renders only the directives (for "show as Caddyfile").
func fragmentBody(s model.Site) string {
	o := s.Opts
	var b strings.Builder
	w := func(ind, f string, a ...any) { b.WriteString(ind + fmt.Sprintf(f, a...) + "\n") }

	for _, m := range o.Matchers {
		writeMatcher(&b, "@"+m.Name, m.Conds)
	}
	for i, r := range o.Rules {
		if !r.Disabled && len(r.Conds) > 0 && r.Group != model.GroupHandlePath {
			writeMatcher(&b, ruleMatcherName(i), r.Conds)
		}
	}

	a := o.Access
	if len(a.BasicAuth) > 0 {
		head := "basic_auth"
		if a.BasicRealm != "" {
			head += " bcrypt " + Quote(a.BasicRealm)
		}
		w("\t", "%s {", head)
		for _, u := range a.BasicAuth {
			w("\t\t", "%s %s", Quote(u.Name), SecretRef(u.HashBlob))
		}
		w("\t", "}")
	}
	if f := a.ForwardAuth; f != nil {
		// route keeps the literal order: the login path first, then the check.
		w("\t", "route {")
		if f.PassPrefix != "" {
			if len(f.PassHeaderUp) > 0 {
				w("\t\t", "reverse_proxy %s %s {", f.PassPrefix, f.Upstream)
				for _, h := range f.PassHeaderUp {
					w("\t\t\t", "header_up %s", headerOpCaddyfile(h))
				}
				w("\t\t", "}")
			} else {
				w("\t\t", "reverse_proxy %s %s", f.PassPrefix, f.Upstream)
			}
		}
		w("\t\t", "forward_auth %s {", f.Upstream)
		w("\t\t\t", "uri %s", Quote(f.URI))
		if len(f.CopyHeaders) > 0 {
			w("\t\t\t", "copy_headers %s", strings.Join(f.CopyHeaders, " "))
		}
		for _, h := range f.HeaderUp {
			w("\t\t\t", "header_up %s", headerOpCaddyfile(h))
		}
		if f.TrustedProxies {
			w("\t\t\t", "trusted_proxies private_ranges")
		}
		if f.Redirect401 != "" {
			w("\t\t\t", "@cp_unauth status 401")
			w("\t\t\t", "handle_response @cp_unauth {")
			w("\t\t\t\t", "redir * %s", f.Redirect401)
			w("\t\t\t", "}")
		}
		w("\t\t", "}")
		w("\t", "}")
	}

	h := o.Headers
	var resp []model.HeaderOp
	if h.Security {
		resp = append(resp, SecurityHeaders...)
	}
	if h.CSP != "" {
		resp = append(resp, model.HeaderOp{Op: "set", Name: "Content-Security-Policy", Value: h.CSP})
	}
	resp = append(resp, h.Response...)
	if len(resp) > 0 {
		w("\t", "header {")
		for _, op := range resp {
			w("\t\t", "%s", headerOpCaddyfile(op))
		}
		w("\t", "}")
	}
	if len(h.Request) > 0 {
		for _, op := range h.Request {
			w("\t", "request_header %s", headerOpCaddyfile(op))
		}
	}
	if len(h.Encode) > 0 {
		if h.EncodeMinimum != "" {
			w("\t", "encode %s {", strings.Join(h.Encode, " "))
			w("\t\t", "minimum_length %d", sizeBytes(h.EncodeMinimum))
			w("\t", "}")
		} else {
			w("\t", "encode %s", strings.Join(h.Encode, " "))
		}
	}
	if h.RequestMaxSize != "" {
		w("\t", "request_body {")
		w("\t\t", "max_size %s", strings.ReplaceAll(h.RequestMaxSize, " ", ""))
		w("\t", "}")
	}

	for _, u := range o.Snippets {
		if len(u.Args) > 0 {
			var args []string
			for _, a := range u.Args {
				args = append(args, Quote(a))
			}
			w("\t", "import %s %s", u.ID, strings.Join(args, " "))
		} else {
			w("\t", "import %s", u.ID)
		}
	}

	// Rules keep the user's order: one outer route block (literal order);
	// handle blocks inside it are mutually exclusive with each other.
	var active []int
	for i, r := range o.Rules {
		if !r.Disabled {
			active = append(active, i)
		}
	}
	if len(active) > 0 {
		w("\t", "route {")
		for _, i := range active {
			writeRule(&b, o.Rules[i], i)
		}
		w("\t", "}")
	}

	for _, e := range o.ErrorPages {
		w("\t", "handle_errors %s {", e.Codes)
		w("\t\t", `header Content-Type "text/html; charset=utf-8"`)
		b.WriteString("\t\trespond " + heredoc(e.HTML) + " {err.status_code}\n")
		w("\t", "}")
	}

	if x := strings.TrimSpace(o.Extra); x != "" {
		b.WriteString(indent(x, "\t") + "\n")
	}
	return b.String()
}

func ruleMatcherName(i int) string { return fmt.Sprintf("@cp_rule%d", i+1) }

func writeMatcher(b *strings.Builder, name string, conds []model.Cond) {
	if len(conds) == 1 && !conds[0].Not {
		b.WriteString("\t" + name + " " + condCaddyfile(conds[0]) + "\n")
		return
	}
	b.WriteString("\t" + name + " {\n")
	for _, c := range conds {
		line := condCaddyfile(c)
		if c.Not {
			line = "not " + line
		}
		b.WriteString("\t\t" + line + "\n")
	}
	b.WriteString("\t}\n")
}

func condCaddyfile(c model.Cond) string {
	vals := strings.Fields(c.Value)
	q := func(vs []string) string {
		out := make([]string, len(vs))
		for i, v := range vs {
			out[i] = Quote(v)
		}
		return strings.Join(out, " ")
	}
	switch c.Type {
	case "expression":
		return "expression " + Quote(strings.TrimSpace(c.Value))
	case "header":
		return "header " + c.Name + " " + Quote(strings.TrimSpace(c.Value))
	case "header_regexp":
		return "header_regexp " + c.Name + " " + Quote(strings.TrimSpace(c.Value))
	case "path_regexp":
		return "path_regexp " + Quote(strings.TrimSpace(c.Value))
	case "query":
		var kv []string
		for _, v := range vals {
			if !strings.Contains(v, "=") {
				v = c.Name + "=" + v
			}
			kv = append(kv, Quote(v))
		}
		return "query " + strings.Join(kv, " ")
	case "file":
		return "file {\n\t\t\ttry_files " + q(vals) + "\n\t\t}"
	}
	return c.Type + " " + q(vals)
}

func writeRule(b *strings.Builder, r model.Rule, i int) {
	head := r.Group
	switch {
	case r.Group == model.GroupHandlePath:
		head += " " + Quote(strings.TrimSpace(r.Conds[0].Value))
	case r.Matcher != "":
		head += " @" + r.Matcher
	case len(r.Conds) > 0:
		head += " " + ruleMatcherName(i)
	}
	if r.Comment != "" {
		b.WriteString("\t\t# " + strings.ReplaceAll(r.Comment, "\n", " ") + "\n")
	}
	b.WriteString("\t\t" + head + " {\n")
	b.WriteString(indent(actionCaddyfile(r), "\t\t\t") + "\n")
	b.WriteString("\t\t}\n")
}

func actionCaddyfile(r model.Rule) string {
	switch r.Action {
	case "proxy":
		return "reverse_proxy " + strings.Join(strings.Fields(r.Upstreams), " ")
	case "redir":
		// "*" keeps a target starting with "/" from being read as a matcher.
		s := "redir * " + r.To
		if r.Code != 0 {
			s += fmt.Sprintf(" %d", r.Code)
		}
		return s
	case "respond":
		s := "respond *"
		if r.Body != "" {
			s += " " + textToken(r.Body)
		}
		if r.Code != 0 {
			s += fmt.Sprintf(" %d", r.Code)
		}
		return s
	case "file_server":
		s := "root * " + Quote(r.Root) + "\n"
		if r.SPA {
			s += "try_files {path} /index.html\n"
		}
		if r.Browse {
			return s + "file_server browse"
		}
		return s + "file_server"
	case "php":
		return "root * " + Quote(r.Root) + "\nphp_fastcgi " + r.Upstreams
	case "rewrite":
		return "rewrite * " + r.To
	case "uri":
		return "uri " + r.URIOp + " " + strings.Join(strings.Fields(r.URIArgs), " ")
	case "abort":
		return "abort"
	case "error":
		s := "error *"
		if r.Body != "" {
			s += " " + Quote(r.Body)
		}
		if r.Code != 0 {
			s += fmt.Sprintf(" %d", r.Code)
		}
		return s
	case "caddyfile":
		return strings.TrimSpace(r.Raw)
	}
	return ""
}

// textToken quotes one-line text, uses a heredoc for multi-line text.
func textToken(s string) string {
	if strings.ContainsAny(s, "\n\r") {
		return heredoc(s)
	}
	return Quote(s)
}

// heredoc renders <<MARKER ... MARKER with the closing marker at column 0, so
// Caddy strips no indentation from the body.
func heredoc(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	marker := "CPBODY"
	for i := 1; strings.Contains(s, marker); i++ {
		marker = fmt.Sprintf("CPBODY%d", i)
	}
	return "<<" + marker + "\n" + strings.TrimRight(s, "\n") + "\n" + marker
}

// ---------- checks before adapting ----------

var (
	importRe   = regexp.MustCompile(`(?m)^\s*import\s+(\S+)`)
	siteOnlyRe = regexp.MustCompile(`(?m)^\s*(bind|log|tls|acme_server)(\s|$|\{)`)
)

// CheckFragmentText rejects what must never reach the adapter: adapt-time
// environment variables, the {file.*} placeholder, imports of files and
// directives that change the server rather than the site's routes.
func CheckFragmentText(text string, snippetIDs map[string]bool) error {
	if strings.Contains(text, "{$") {
		return fmt.Errorf("environment placeholders {$...} are not allowed")
	}
	if strings.Contains(text, "{file.") {
		return fmt.Errorf("the {file.*} placeholder is not allowed: it reads files of the Caddy container")
	}
	if strings.Contains(text, "{env.") {
		return fmt.Errorf("the {env.*} placeholder is not allowed: it exposes Caddy's environment")
	}
	for _, m := range importRe.FindAllStringSubmatch(text, -1) {
		if !snippetIDs[m[1]] {
			return fmt.Errorf("import %s: only snippets of the panel can be imported (files cannot)", m[1])
		}
	}
	if m := siteOnlyRe.FindStringSubmatch(text); m != nil {
		return fmt.Errorf("%s is not allowed here: it changes the server, not the site (use the site's fields)", m[1])
	}
	return nil
}

// ---------- extracting the adapted result ----------

// ExtractFragment takes `caddy adapt` output for a fragment and returns the
// compiled handlers, after the policy check.
func ExtractFragment(adapted []byte, fragment string) (*model.Compiled, error) {
	var cfg struct {
		Apps map[string]json.RawMessage `json:"apps"`
	}
	if err := json.Unmarshal(adapted, &cfg); err != nil {
		return nil, fmt.Errorf("adapted config: %w", err)
	}
	for k := range cfg.Apps {
		if k != "http" {
			return nil, fmt.Errorf("the fragment configures the %q app; only site directives are allowed", k)
		}
	}
	var http struct {
		Servers map[string]map[string]json.RawMessage `json:"servers"`
	}
	if err := json.Unmarshal(cfg.Apps["http"], &http); err != nil || len(http.Servers) != 1 {
		return nil, fmt.Errorf("the fragment must stay inside its site block")
	}
	var srv map[string]json.RawMessage
	for _, v := range http.Servers {
		srv = v
	}
	for k := range srv {
		switch k {
		case "listen", "routes", "errors", "named_routes":
		default:
			return nil, fmt.Errorf("the fragment changes server option %q; only site directives are allowed", k)
		}
	}
	var listen []string
	if err := json.Unmarshal(srv["listen"], &listen); err != nil || len(listen) != 1 || listen[0] != ":80" {
		return nil, fmt.Errorf("the fragment changes the listen address")
	}
	type route struct {
		Match  []map[string]json.RawMessage `json:"match"`
		Handle []json.RawMessage            `json:"handle"`
	}
	ourHost := func(r route) bool {
		if len(r.Match) != 1 || len(r.Match[0]) != 1 {
			return false
		}
		var hosts []string
		if err := json.Unmarshal(r.Match[0]["host"], &hosts); err != nil {
			return false
		}
		return len(hosts) == 1 && hosts[0] == FragmentHost
	}
	var routes []route
	if raw, ok := srv["routes"]; ok {
		if err := json.Unmarshal(raw, &routes); err != nil {
			return nil, fmt.Errorf("fragment routes: %w", err)
		}
	}
	c := &model.Compiled{}
	switch {
	case len(routes) == 0, len(routes) == 1 && ourHost(routes[0]) && len(routes[0].Handle) == 0:
		// only handle_errors / named routes
	case len(routes) == 1 && ourHost(routes[0]) && len(routes[0].Handle) == 1:
		c.Handler = routes[0].Handle[0]
	default:
		return nil, fmt.Errorf("the fragment must stay inside its site block")
	}
	if raw, ok := srv["errors"]; ok {
		var e struct {
			Routes []route `json:"routes"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("fragment error routes: %w", err)
		}
		var out []json.RawMessage
		for _, r := range e.Routes {
			if !ourHost(r) {
				return nil, fmt.Errorf("the fragment must stay inside its site block")
			}
			// Error routes come as host match + subroute; keep the inner routes.
			for _, h := range r.Handle {
				var sub struct {
					Handler string            `json:"handler"`
					Routes  []json.RawMessage `json:"routes"`
				}
				if err := json.Unmarshal(h, &sub); err != nil || sub.Handler != "subroute" {
					return nil, fmt.Errorf("unexpected error handler %q", sub.Handler)
				}
				out = append(out, sub.Routes...)
			}
		}
		if len(out) > 0 {
			c.Errors, _ = json.Marshal(out)
		}
	}
	if raw, ok := srv["named_routes"]; ok {
		if err := json.Unmarshal(raw, &c.NamedRoutes); err != nil {
			return nil, fmt.Errorf("fragment named routes: %w", err)
		}
	}
	if err := checkPolicy(c); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(fragment))
	c.Hash = hex.EncodeToString(sum[:])
	return c, nil
}

// checkPolicy walks every handler of the compiled fragment and refuses what
// would let a site editor escape their site: proxying into Caddy's admin
// socket or data, serving Caddy's own files, enabling the ACME server.
func checkPolicy(c *model.Compiled) error {
	parts := []json.RawMessage{c.Handler, c.Errors}
	names := make([]string, 0, len(c.NamedRoutes))
	for n := range c.NamedRoutes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		parts = append(parts, c.NamedRoutes[n])
	}
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		var v any
		if err := json.Unmarshal(p, &v); err != nil {
			return err
		}
		if err := walkPolicy(v); err != nil {
			return err
		}
	}
	return nil
}

func walkPolicy(v any) error {
	switch x := v.(type) {
	case map[string]any:
		switch h, _ := x["handler"].(string); h {
		case "acme_server":
			return fmt.Errorf("acme_server is configured on the Certificate authorities page, not in a site")
		case "templates":
			// Template actions ({{env}}, {{placeholder}}, {{readFile}}) read
			// Caddy's environment and files at request time; no placeholder
			// check can see them.
			return fmt.Errorf("templates is not allowed: templates can read Caddy's environment and files")
		}
		for k, val := range x {
			if err := model.NoSecretRefs("the fragment", k); err != nil {
				return err
			}
			if s, ok := val.(string); ok {
				if err := checkValue(k, s); err != nil {
					return err
				}
			}
			if k == "upstreams" {
				if list, ok := val.([]any); ok {
					for _, u := range list {
						if m, ok := u.(map[string]any); ok {
							if d, ok := m["dial"].(string); ok {
								if err := checkDial(d); err != nil {
									return err
								}
							}
						}
					}
				}
			}
			if err := walkPolicy(val); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range x {
			if err := walkPolicy(e); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkValue(key, s string) error {
	if strings.Contains(s, "{file.") || strings.Contains(s, "{env.") {
		return fmt.Errorf("placeholder in %q is not allowed", key)
	}
	switch key {
	case "template_file":
		// file_server browse: the listing template runs with the same
		// functions as the templates handler.
		return fmt.Errorf("file_server browse: a custom template file is not allowed")
	case "root", "file_root":
		if s == "{http.vars.root}" {
			return nil
		}
		if strings.Contains(s, "{") {
			return fmt.Errorf("%s: placeholders are not allowed in file roots", key)
		}
		return model.SafePath(s)
	case "dial":
		return checkDial(s)
	}
	return nil
}

func checkDial(d string) error {
	if strings.Contains(d, "{") {
		return fmt.Errorf("upstream %q: placeholders are not allowed", d)
	}
	if rest, ok := strings.CutPrefix(d, "unix/"); ok {
		return model.SafePath(rest)
	}
	return nil
}

// ---------- secrets ----------

// SecretIDs returns the secret blob IDs referenced by compiled fragments.
func SecretIDs(sites []model.Site) []string {
	var ids []string
	for _, s := range sites {
		for _, u := range s.Opts.Access.BasicAuth {
			ids = append(ids, u.HashBlob)
		}
	}
	return ids
}

// CheckSecretRefs makes sure the only secret references in a site's fragment
// are the ones the panel wrote itself: one per basic_auth user, pointing at
// that user's hash. Anything else is user text trying to pull a stored
// secret into the config.
func CheckSecretRefs(fragment string, s model.Site) error {
	own := map[string]bool{}
	for _, u := range s.Opts.Access.BasicAuth {
		own[u.HashBlob] = true
	}
	refs := secretRefRe.FindAllString(fragment, -1)
	if strings.Count(fragment, "cp-secret:") != len(refs) || len(refs) != len(s.Opts.Access.BasicAuth) {
		return fmt.Errorf("cp-secret: references are not allowed: stored secrets cannot be used in rules or snippets")
	}
	for _, r := range refs {
		if !own[strings.TrimPrefix(r, "cp-secret:")] {
			return fmt.Errorf("cp-secret: references are not allowed: stored secrets cannot be used in rules or snippets")
		}
	}
	return nil
}

// withSecrets returns the site with the basic_auth hashes filled into its
// compiled handler. Only the site's own hashes are substituted and only
// there: a reference anywhere else in the config stays the literal text.
func withSecrets(s model.Site, secrets map[string]string) (model.Site, error) {
	c := s.Opts.Compiled
	if c == nil || len(c.Handler) == 0 || len(s.Opts.Access.BasicAuth) == 0 {
		return s, nil
	}
	own := map[string]string{}
	for _, u := range s.Opts.Access.BasicAuth {
		v, ok := secrets[u.HashBlob]
		if !ok {
			return s, fmt.Errorf("site %s: stored secret %s is missing, enter it again", s.Name, u.HashBlob)
		}
		own[u.HashBlob] = v
	}
	cc := *c
	cc.Handler = substituteSecrets(c.Handler, own)
	s.Opts.Compiled = &cc
	return s, nil
}

// substituteSecrets replaces cp-secret:<id> references with the given
// secrets; references to other IDs are left as they are.
func substituteSecrets(cfg []byte, secrets map[string]string) []byte {
	return secretRefRe.ReplaceAllFunc(cfg, func(m []byte) []byte {
		v, ok := secrets[strings.TrimPrefix(string(m), "cp-secret:")]
		if !ok {
			return m
		}
		q, _ := json.Marshal(v)
		return q[1 : len(q)-1]
	})
}

// CheckBraces makes sure user text keeps its braces balanced, so it cannot
// close (or swallow the end of) the block it is pasted into. Quoted strings,
// backtick strings, comments and heredocs are skipped.
func CheckBraces(text string) error {
	depth, line := 0, 1
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\n':
			line++
		case c == '\\':
			i++
		case c == '"' || c == '`':
			for i++; i < len(text) && text[i] != c; i++ {
				if text[i] == '\\' && c == '"' {
					i++
				} else if text[i] == '\n' {
					line++
				}
			}
		case c == '#' && (i == 0 || text[i-1] == ' ' || text[i-1] == '\t' || text[i-1] == '\n'):
			for i < len(text) && text[i] != '\n' {
				i++
			}
			i--
		case c == '<' && strings.HasPrefix(text[i:], "<<"):
			end := strings.IndexByte(text[i:], '\n')
			marker := ""
			if end > 0 {
				marker = strings.TrimSpace(text[i+2 : i+end])
			}
			if marker == "" || strings.ContainsAny(marker, " {}") {
				continue
			}
			// Skip to a line that is only the marker (optionally indented).
			rest := text[i+end+1:]
			j := 0
			for _, l := range strings.SplitAfter(rest, "\n") {
				line++
				t := strings.TrimSpace(l)
				if t == marker || strings.HasPrefix(t, marker+" ") {
					break
				}
				j += len(l)
			}
			i += end + j
		case c == '{':
			// "{" glued to a token is a placeholder such as {host}.
			if k := strings.IndexAny(text[i:], "} \t\n"); k > 0 && text[i+k] == '}' {
				i += k
				continue
			}
			depth++
		case c == '}':
			depth--
			if depth < 0 {
				return fmt.Errorf("line %d: unexpected }", line)
			}
		}
	}
	if depth != 0 {
		return fmt.Errorf("%d unclosed {", depth)
	}
	return nil
}
