package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zqpmv/Berth/internal/apply"
	"github.com/zqpmv/Berth/internal/caddycfg"
	"github.com/zqpmv/Berth/internal/importer"
	"github.com/zqpmv/Berth/internal/model"
	"github.com/zqpmv/Berth/internal/obs"
)

// ---------- Server page (global options) ----------

type serverData struct {
	O          model.ServerOptions
	Logs       []model.NamedLog // existing + one blank row
	ErrorPages []model.ErrorPage
	Caddyfile  string
	Admin      string
	HTTPPort   int
	HTTPSPort  int
	LogDir     string
	EventsMods []string
	DNSIssuers []model.Issuer // certificate sources that have a DNS provider
	Error      string
	Fragment   string
	Saved      bool
	Preview    *apply.Preview
}

func (s *Server) serverData(ctx context.Context, o model.ServerOptions) serverData {
	st, _ := s.st.Settings(ctx)
	d := serverData{O: o, Admin: st.AdminListen, HTTPPort: st.HTTPPort, HTTPSPort: st.HTTPSPort, LogDir: s.cfg.Applier.LogDir()}
	d.Logs = append(append([]model.NamedLog{}, o.Logs...), model.NamedLog{})
	d.ErrorPages = append(append([]model.ErrorPage{}, o.ErrorPages...), model.ErrorPage{})
	d.Caddyfile = caddycfg.ServerCaddyfile(o, st.HTTPPort, st.HTTPSPort, d.LogDir)
	if p, err := s.st.PKI(ctx); err == nil {
		for _, is := range p.Issuers {
			if is.Challenge == model.ChallengeDNS {
				d.DNSIssuers = append(d.DNSIssuers, is)
			}
		}
	}
	for _, m := range s.cfg.Applier.Status().Modules {
		if strings.HasPrefix(m, "events.handlers.") {
			d.EventsMods = append(d.EventsMods, m)
		}
	}
	return d
}

func (s *Server) serverPage(w http.ResponseWriter, r *http.Request) {
	st, _ := s.st.Settings(r.Context())
	d := s.serverData(r.Context(), st.Server)
	d.Saved = r.URL.Query().Get("saved") == "1"
	s.render(w, http.StatusOK, "server", s.page(r, "server", d))
}

func words(r *http.Request, k string) []string { return strings.Fields(r.FormValue(k)) }

func lines(r *http.Request, k string) []string {
	var out []string
	for _, l := range strings.Split(r.FormValue(k), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func parseRoll(r *http.Request, p string) model.LogRoll {
	return model.LogRoll{SizeMB: atoi(r.FormValue(p + "roll_size")), Keep: atoi(r.FormValue(p + "roll_keep")),
		KeepDays: atoi(r.FormValue(p + "roll_days"))}
}

func parseNamedLog(r *http.Request, p string) model.NamedLog {
	return model.NamedLog{
		Name: trimmed(r, p+"name"), Output: r.FormValue(p + "output"), File: trimmed(r, p+"file"),
		Format: r.FormValue(p + "format"), Level: r.FormValue(p + "level"),
		Incl: words(r, p+"include"), Excl: words(r, p+"exclude"), Roll: parseRoll(r, p),
	}
}

func parseServerConf(r *http.Request, p string) model.ServerConf {
	return model.ServerConf{
		ProxyProtocol: r.FormValue(p+"proxy_protocol") == "on", ProxyProtocolTimeout: trimmed(r, p+"pp_timeout"),
		ProxyProtocolAllow: words(r, p+"pp_allow"), ProxyProtocolDeny: words(r, p+"pp_deny"),
		ProxyProtocolPolicy: r.FormValue(p + "pp_policy"),
		ReadBody:            trimmed(r, p+"read_body"), ReadHeader: trimmed(r, p+"read_header"),
		Write: trimmed(r, p+"write"), Idle: trimmed(r, p+"idle"),
		KeepaliveInterval: trimmed(r, p+"ka_interval"), KeepaliveIdle: trimmed(r, p+"ka_idle"),
		KeepaliveCount: atoi(r.FormValue(p + "ka_count")),
		TrustedProxies: words(r, p+"trusted"), TrustedStrict: r.FormValue(p+"trusted_strict") == "on",
		TrustedUnix: r.FormValue(p+"trusted_unix") == "on", ClientIPHeaders: words(r, p+"client_ip_headers"),
		MaxHeaderSize: trimmed(r, p+"max_header_size"), Protocols: r.Form[p+"protocols"],
		StrictSNIHost: r.FormValue(p + "strict_sni"), ZeroRTTOff: r.FormValue(p+"zero_rtt_off") == "on",
		LogCredentials: r.FormValue(p+"log_credentials") == "on", EnableFullDuplex: r.FormValue(p+"full_duplex") == "on",
		Trace: r.FormValue(p+"trace") == "on",
	}
}

func parseErrorPages(r *http.Request) []model.ErrorPage {
	var out []model.ErrorPage
	for i := 0; i < 20; i++ {
		k := strconv.Itoa(i)
		codes, html := strings.Join(strings.Fields(r.FormValue("ep_codes_"+k)), " "), strings.TrimSpace(r.FormValue("ep_html_"+k))
		if codes != "" && html != "" {
			out = append(out, model.ErrorPage{Codes: codes, HTML: strings.ReplaceAll(html, "\r\n", "\n")})
		}
	}
	return out
}

// parseServerForm reads the form; the caller has parsed it.
func parseServerForm(r *http.Request, cur model.ServerOptions) model.ServerOptions {
	o := model.ServerOptions{
		Debug: r.FormValue("debug") == "on", DefaultBind: words(r, "default_bind"),
		GracePeriod: trimmed(r, "grace_period"), ShutdownDelay: trimmed(r, "shutdown_delay"),
		StorageCleanInterval: trimmed(r, "storage_clean_interval"), Order: lines(r, "order"),
		AutoHTTPS:  r.FormValue("auto_https"),
		DefaultLog: parseNamedLog(r, "dl_"),
		Metrics:    r.FormValue("metrics") == "on", MetricsPerHost: r.FormValue("metrics_per_host") == "on",
		MetricsCatchall: r.FormValue("metrics_catchall") == "on", MetricsOTLP: r.FormValue("metrics_otlp") == "on",
		RenewInterval: trimmed(r, "renew_interval"), OCSPInterval: trimmed(r, "ocsp_interval"),
		OCSPStaplingOff: r.FormValue("ocsp_off") == "on", RenewalWindowRatio: trimmed(r, "renewal_window_ratio"),
		DefaultSNI: strings.ToLower(trimmed(r, "default_sni")), FallbackSNI: strings.ToLower(trimmed(r, "fallback_sni")),
		KeyType: r.FormValue("key_type"), CertLifetime: trimmed(r, "cert_lifetime"),
		TLSResolvers: words(r, "tls_resolvers"), PreferredSmallest: r.FormValue("preferred_smallest") == "on",
		PreferredRootCN: lines(r, "preferred_root_cn"), PreferredAnyCN: lines(r, "preferred_any_cn"),
		ECH:    words(r, "ech"),
		ECHDNS: strings.TrimSpace(r.FormValue("ech_dns")),
		HTTPS:  parseServerConf(r, "https_"), HTTP: parseServerConf(r, "http_"),
		ErrorPages: parseErrorPages(r),
	}
	o.DefaultLog.Name = ""
	for i := 0; i < 20; i++ {
		l := parseNamedLog(r, "log_"+strconv.Itoa(i)+"_")
		if l.Name != "" {
			o.Logs = append(o.Logs, l)
		}
	}
	o.Compiled = cur.Compiled
	return o
}

func (s *Server) serverSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.parseForm(w, r, 1<<20) {
		return
	}
	st, _ := s.st.Settings(ctx)
	o := parseServerForm(r, st.Server)
	d := s.serverData(ctx, o)
	fail := func(err error) {
		d.Error = err.Error()
		var ce *apply.CompileError
		if errors.As(err, &ce) {
			d.Error, d.Fragment = ce.Error(), ce.Fragment
		}
		s.render(w, http.StatusUnprocessableEntity, "server", s.page(r, "server", d))
	}
	if err := o.Validate(); err != nil {
		fail(err)
		return
	}
	if s.cfg.Applier.LogDir() == "" {
		for _, l := range o.Logs {
			if l.Output == "file" {
				fail(errors.New(T(pickLang(r), "sv.no_log_dir")))
				return
			}
		}
	}
	// The order lines change how every fragment adapts: recompile them all.
	orderChanged := !slices.Equal(o.Order, st.Server.Order)
	var sites []model.Site
	if orderChanged {
		sites, _ = s.st.Sites(ctx)
		snippets, _ := s.st.Snippets(ctx)
		if err := s.cfg.Applier.CompileAllOrder(ctx, sites, snippets, o.Order); err != nil {
			fail(err)
			return
		}
	}
	if err := s.cfg.Applier.CompileServer(ctx, &o); err != nil {
		fail(err)
		return
	}
	st.Server = o
	if r.FormValue("preview") == "1" {
		desired, err := s.cfg.Applier.Desired(ctx)
		if err == nil {
			desired.Settings = st
			if orderChanged {
				desired.Sites = sites
			}
			d.Preview, err = s.cfg.Applier.Preview(ctx, desired)
		}
		if err != nil {
			fail(err)
			return
		}
		s.render(w, http.StatusOK, "server", s.page(r, "server", d))
		return
	}
	_, err := s.cfg.Applier.Change(ctx, s.actor(r), "server options",
		func(m *model.Desired) error {
			m.Settings.Server = o
			if orderChanged {
				m.Sites = sites
			}
			return nil
		},
		func(ctx context.Context) error {
			cur, err := s.st.Settings(ctx)
			if err != nil {
				return err
			}
			cur.Server = o
			if err := s.st.SaveSettings(ctx, cur); err != nil {
				return err
			}
			for i := range sites {
				if err := s.st.SaveSite(ctx, &sites[i]); err != nil {
					return err
				}
			}
			return nil
		})
	if err != nil {
		fail(err)
		return
	}
	s.auditLog(r, "settings.server", "global", "")
	s.redirect(w, r, "/server?saved=1")
}

// ---------- site Logs tab ----------

type siteLogsData struct {
	siteTab
	Entries []obs.Entry
	LogDir  string
	Filters []model.LogFilter
	ReadErr string
}

func (s *Server) siteLogsData(ctx context.Context, site model.Site) siteLogsData {
	d := siteLogsData{siteTab: s.tabData(ctx, site, "logs"), LogDir: s.cfg.Applier.LogDir()}
	d.Filters = append(append([]model.LogFilter{}, site.Opts.Log.Filters...), model.LogFilter{}, model.LogFilter{})
	if d.LogDir != "" && site.Opts.Log.Enabled {
		var err error
		d.Entries, _, err = obs.Tail(filepath.Join(d.LogDir, model.AccessLogName(site.ID)), 1<<20, 30, obs.Filter{})
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			d.ReadErr = err.Error()
		}
	}
	return d
}

func (s *Server) siteLogs(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	d := s.siteLogsData(r.Context(), *site)
	d.Saved = r.URL.Query().Get("saved") == "1"
	s.render(w, http.StatusOK, "site_logs", s.page(r, "sites", d))
}

func (s *Server) siteLogsSave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.loadSite(w, r)
	if !ok {
		return
	}
	l := model.SiteLog{
		Enabled: r.FormValue("log_enabled") == "on", Format: r.FormValue("log_format"),
		Roll: parseRoll(r, ""), SkipPaths: words(r, "skip_paths"),
	}
	for i := 0; i < 12; i++ {
		k := strconv.Itoa(i)
		f := model.LogFilter{Field: trimmed(r, "lf_field_"+k), Op: r.FormValue("lf_op_" + k), Value: trimmed(r, "lf_value_"+k)}
		if f.Field != "" && f.Op != "" {
			l.Filters = append(l.Filters, f)
		}
	}
	site.Opts.Log = l
	fail := func(msg string) {
		d := s.siteLogsData(r.Context(), *site)
		d.Error = msg
		s.render(w, http.StatusUnprocessableEntity, "site_logs", s.page(r, "sites", d))
	}
	if l.Enabled && s.cfg.Applier.LogDir() == "" {
		fail(T(pickLang(r), "sv.no_log_dir"))
		return
	}
	if err := l.Validate(); err != nil {
		fail(err.Error())
		return
	}
	s.saveSiteOpts(w, r, *site, "logs", "access log", "/sites/"+site.ID+"/logs")
}

func urlEscape(s string) string { return url.QueryEscape(s) }

// ---------- Logs page ----------

type logsQuery struct {
	Src    string // access, caddy, certs
	Site   string
	Status string
	IP     string
	Host   string
	Q      string
	Level  string
	Live   bool
}

func (q logsQuery) filter() obs.Filter {
	return obs.Filter{Status: q.Status, IP: q.IP, Host: q.Host, Q: q.Q, Level: q.Level}
}

func (q logsQuery) Encode() string {
	v := make([]string, 0, 8)
	add := func(k, val string) {
		if val != "" {
			v = append(v, k+"="+urlEscape(val))
		}
	}
	add("src", q.Src)
	add("site", q.Site)
	add("status", q.Status)
	add("ip", q.IP)
	add("host", q.Host)
	add("q", q.Q)
	add("level", q.Level)
	return strings.Join(v, "&")
}

type logRow struct {
	obs.Entry
	Site string
}

type logsData struct {
	Q        logsQuery
	Sites    []model.Site // sites with access logs
	Rows     []logRow
	Events   []obs.CertEvent
	LogDir   string
	NoneOn   bool
	ReadErrs []string
}

func parseLogsQuery(r *http.Request) logsQuery {
	q := logsQuery{Src: r.FormValue("src"), Site: r.FormValue("site"), Status: trimmed(r, "status"), IP: trimmed(r, "ip"),
		Host: trimmed(r, "host"), Q: trimmed(r, "q"), Level: r.FormValue("level"), Live: r.FormValue("live") != "0"}
	if q.Src != "caddy" && q.Src != "certs" {
		q.Src = "access"
	}
	return q
}

// logFiles returns the files to read for a query and a site name per file.
func (s *Server) logFiles(ctx context.Context, q logsQuery) (map[string]string, []model.Site) {
	dir := s.cfg.Applier.LogDir()
	files := map[string]string{}
	all, _ := s.st.Sites(ctx)
	var logged []model.Site
	for _, site := range all {
		if site.Opts.Log.Enabled {
			logged = append(logged, site)
		}
	}
	if dir == "" {
		return files, logged
	}
	switch q.Src {
	case "access":
		for _, site := range logged {
			if q.Site == "" || q.Site == site.ID {
				files[filepath.Join(dir, model.AccessLogName(site.ID))] = site.Name
			}
		}
	default:
		files[filepath.Join(dir, model.PanelLogName)] = ""
	}
	return files, logged
}

func (s *Server) logsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := parseLogsQuery(r)
	files, logged := s.logFiles(ctx, q)
	d := logsData{Q: q, Sites: logged, LogDir: s.cfg.Applier.LogDir(), NoneOn: len(logged) == 0}
	f := q.filter()
	if q.Src == "certs" {
		f = obs.Filter{Q: q.Q}
	}
	n := 300
	if q.Src == "certs" {
		n = 5000
	}
	for path, site := range files {
		entries, _, err := obs.Tail(path, 8<<20, n, f)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			d.ReadErrs = append(d.ReadErrs, err.Error())
		}
		for _, e := range entries {
			d.Rows = append(d.Rows, logRow{Entry: e, Site: site})
		}
	}
	sort.SliceStable(d.Rows, func(i, j int) bool { return d.Rows[i].TS.After(d.Rows[j].TS) })
	if q.Src == "certs" {
		es := make([]obs.Entry, len(d.Rows))
		for i, r := range d.Rows {
			es[i] = r.Entry
		}
		d.Events, d.Rows = obs.CertEvents(es), nil
	} else if len(d.Rows) > 300 {
		d.Rows = d.Rows[:300]
	}
	s.render(w, http.StatusOK, "logs", s.page(r, "logs", d))
}

// logsStream sends new log rows as server-sent events (HTMX SSE extension).
func (s *Server) logsStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusNotImplemented)
		return
	}
	ctx := r.Context()
	q := parseLogsQuery(r)
	files, _ := s.logFiles(ctx, q)
	offsets := map[string]int64{}
	for p := range files {
		if st, err := os.Stat(p); err == nil {
			offsets[p] = st.Size()
		}
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	fmt.Fprint(w, ": connected\n\n")
	fl.Flush()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	hb := time.NewTicker(25 * time.Second)
	defer hb.Stop()
	page := s.page(r, "logs", nil)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hb.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case <-tick.C:
			var rows []logRow
			for p, site := range files {
				entries, off, err := obs.Follow(p, offsets[p], q.filter())
				if err != nil {
					continue
				}
				offsets[p] = off
				for _, e := range entries {
					rows = append(rows, logRow{Entry: e, Site: site})
				}
			}
			if len(rows) == 0 {
				continue
			}
			// Newest first, like the table.
			sort.SliceStable(rows, func(i, j int) bool { return rows[i].TS.After(rows[j].TS) })
			page.Data = logsData{Q: q, Rows: rows}
			var buf bytes.Buffer
			if err := s.pages["logs"].ExecuteTemplate(&buf, "rows", page); err != nil {
				s.log.Error("log rows", "err", err)
				return
			}
			fmt.Fprint(w, "event: rows\n")
			for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
				fmt.Fprintf(w, "data: %s\n", l)
			}
			fmt.Fprint(w, "\n")
			fl.Flush()
		}
	}
}

// ---------- Metrics ----------

type metricsData struct {
	Snap    obs.Snapshot
	Err     string
	Sites   map[string]string // host → site ID
	Enabled bool              // metrics global option
}

func (s *Server) metricsSnapshot(ctx context.Context) (obs.Snapshot, error) {
	raw, err := s.cfg.Caddy.Metrics(ctx)
	if err != nil {
		return obs.Snapshot{}, err
	}
	s.metricsMu.Lock()
	defer s.metricsMu.Unlock()
	snap := obs.Summarize(obs.ParseProm(raw), time.Now(), s.lastMetrics)
	if s.lastMetrics == nil || time.Since(s.lastMetrics.At) > 3*time.Second {
		s.lastMetrics = &snap
	}
	return snap, nil
}

func (s *Server) metricsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := metricsData{Sites: map[string]string{}}
	st, _ := s.st.Settings(ctx)
	d.Enabled = st.Server.Metrics || st.Server.MetricsPerHost || st.Server.MetricsCatchall || st.Server.MetricsOTLP
	snap, err := s.metricsSnapshot(ctx)
	if err != nil {
		d.Err = err.Error()
	}
	d.Snap = snap
	sites, _ := s.st.Sites(ctx)
	for _, site := range sites {
		for _, h := range site.Hosts {
			d.Sites[h] = site.ID
		}
	}
	name := "metrics"
	if r.Header.Get("HX-Request") == "true" && r.FormValue("part") == "1" {
		name = "metrics#body"
	}
	s.render(w, http.StatusOK, name, s.page(r, "metrics", d))
}

// ---------- Import Caddyfile ----------

type importData struct {
	Text    string
	Plan    *importer.Plan
	Error   string
	Applied bool
}

func (s *Server) importPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "import", s.page(r, "import", importData{}))
}

// buildImport adapts the text with Caddy (syntax check), builds the plan and
// compiles every imported site; sites Caddy refuses are dropped with a note.
func (s *Server) buildImport(ctx context.Context, text string) (*importer.Plan, error) {
	if _, _, err := s.cfg.Caddy.Adapt(ctx, []byte(text), "text/caddyfile"); err != nil {
		return nil, fmt.Errorf("caddy: %v", err)
	}
	st, _ := s.st.Settings(ctx)
	snippets, _ := s.st.Snippets(ctx)
	existing := map[string]string{}
	for _, sn := range snippets {
		existing[sn.ID] = sn.Body
	}
	plan, err := importer.Parse(text, importer.Existing{
		HostOwner: func(h string) string { o, _ := s.st.HostOwner(ctx, h); return o },
		Snippets:  existing, Server: st.Server,
	})
	if err != nil {
		return nil, err
	}
	all := append(append([]model.Snippet{}, snippets...), plan.Snippets...)
	var ok []model.Site
	for _, site := range plan.Sites {
		if _, err := s.cfg.Applier.CompileOrder(ctx, &site, all, plan.Server.Order); err != nil {
			msg := err.Error()
			var ce *apply.CompileError
			if errors.As(err, &ce) {
				msg = ce.Msg
			}
			plan.Notes = append(plan.Notes, importer.Note{Where: site.Name, Text: msg, Skip: true})
			continue
		}
		ok = append(ok, site)
	}
	plan.Sites = ok
	return &plan, nil
}

func (s *Server) importSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	text := strings.ReplaceAll(r.FormValue("caddyfile"), "\r\n", "\n")
	d := importData{Text: text}
	plan, err := s.buildImport(ctx, text)
	if err != nil {
		d.Error = err.Error()
		s.render(w, http.StatusUnprocessableEntity, "import", s.page(r, "import", d))
		return
	}
	d.Plan = plan
	if r.FormValue("apply") != "1" {
		s.render(w, http.StatusOK, "import", s.page(r, "import", d))
		return
	}
	if len(plan.Sites) == 0 && len(plan.Snippets) == 0 && len(plan.ServerSet) == 0 {
		d.Error = T(pickLang(r), "im.nothing")
		s.render(w, http.StatusUnprocessableEntity, "import", s.page(r, "import", d))
		return
	}
	st, _ := s.st.Settings(ctx)
	st.Server = plan.Server
	if plan.ACMEEmail != "" && st.ACMEEmail == "" {
		st.ACMEEmail = plan.ACMEEmail
	}
	if plan.LocalCert {
		st.DefaultTLS = model.TLSInternal
	}
	if err := s.cfg.Applier.CompileServer(ctx, &st.Server); err != nil {
		d.Error = err.Error()
		s.render(w, http.StatusUnprocessableEntity, "import", s.page(r, "import", d))
		return
	}
	snippets, _ := s.st.Snippets(ctx)
	newSnips := append(append([]model.Snippet{}, snippets...), plan.Snippets...)
	sites := plan.Sites
	_, err = s.cfg.Applier.Change(ctx, s.actor(r), fmt.Sprintf("import Caddyfile (%d sites)", len(sites)),
		func(m *model.Desired) error {
			m.Settings = st
			m.Snippets = newSnips
			m.Sites = append(m.Sites, sites...)
			return nil
		},
		func(ctx context.Context) error {
			if err := s.st.SaveSettings(ctx, st); err != nil {
				return err
			}
			if err := s.st.SaveSnippets(ctx, newSnips); err != nil {
				return err
			}
			for i := range sites {
				if err := s.st.SaveSite(ctx, &sites[i]); err != nil {
					return err
				}
			}
			return nil
		})
	if err != nil {
		d.Error = err.Error()
		s.render(w, http.StatusUnprocessableEntity, "import", s.page(r, "import", d))
		return
	}
	s.auditLog(r, "import.caddyfile", fmt.Sprintf("%d sites, %d snippets", len(sites), len(plan.Snippets)), strings.Join(plan.ServerSet, " "))
	s.redirect(w, r, "/sites?imported="+strconv.Itoa(len(sites)))
}

// ---------- auto-publish ----------

func (s *Server) autoPublishRun(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AutoPublish != nil {
		if s.cfg.Discovery != nil {
			s.cfg.Discovery.Refresh()
		}
		s.cfg.AutoPublish.Reconcile(r.Context())
	}
	s.redirect(w, r, "/settings#autopublish")
}

// overviewObs is the Overview widgets fed by Caddy's log and metrics.
type overviewObs struct {
	Errors  []obs.Entry
	Events  []obs.CertEvent
	Snap    *obs.Snapshot
	LogDir  bool
	Metrics bool
}

func (s *Server) overviewObs(ctx context.Context) overviewObs {
	o := overviewObs{LogDir: s.cfg.Applier.LogDir() != ""}
	if o.LogDir {
		p := filepath.Join(s.cfg.Applier.LogDir(), model.PanelLogName)
		o.Errors, _, _ = obs.Tail(p, 2<<20, 5, obs.Filter{Level: "error"})
		all, _, _ := obs.Tail(p, 2<<20, 2000, obs.Filter{})
		if ev := obs.CertEvents(all); len(ev) > 0 {
			o.Events = ev[:min(5, len(ev))]
		}
	}
	st, _ := s.st.Settings(ctx)
	o.Metrics = st.Server.Metrics || st.Server.MetricsPerHost
	if o.Metrics {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if snap, err := s.metricsSnapshot(cctx); err == nil {
			o.Snap = &snap
		}
	}
	return o
}
