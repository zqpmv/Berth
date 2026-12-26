package web

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zqpmv/Berth/internal/apply"
	"github.com/zqpmv/Berth/internal/autopub"
	"github.com/zqpmv/Berth/internal/model"
	"github.com/zqpmv/Berth/internal/store"
)

type overviewData struct {
	Status      apply.Status
	Settings    model.Settings
	Sites       int
	SitesOn     int
	Containers  int
	Unpublished int
	Down        []string
	Expiring    []string
	CustomSoon  []model.CustomCert
	ClientSoon  []store.ClientCert
	Recent      []store.AuditEntry
	DockerErr   string
	Obs         overviewObs
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := overviewData{Status: s.cfg.Applier.Status()}
	d.Settings, _ = s.st.Settings(ctx)
	if p, err := s.st.PKI(ctx); err == nil {
		days := p.CertWarnDays
		if days <= 0 {
			days = 14
		}
		for _, c := range p.Certs {
			if time.Until(c.NotAfter) < time.Duration(days)*24*time.Hour {
				d.CustomSoon = append(d.CustomSoon, c)
			}
		}
	}
	if certs, err := s.st.ClientCerts(ctx); err == nil {
		now, days := time.Now(), s.certWarnDays(ctx)
		for _, c := range certs {
			if expiresSoon(c, now, days) {
				d.ClientSoon = append(d.ClientSoon, c)
			}
		}
	}
	sites, _ := s.st.Sites(ctx)
	d.Sites = len(sites)
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for _, x := range sites {
		if !x.Enabled {
			continue
		}
		d.SitesOn++
		for _, u := range x.Upstreams {
			if !s.cfg.Checker.BackendUp(cctx, u.Dial) {
				d.Down = append(d.Down, x.Name+" → "+u.Dial)
			}
		}
		if x.EffectiveTLS(d.Settings) != model.TLSNone && len(x.Hosts) > 0 {
			if ci := s.cfg.Checker.Cert(cctx, x.Hosts[0]); ci.RenewalOverdue() {
				d.Expiring = append(d.Expiring, x.Hosts[0])
			}
		}
	}
	if s.cfg.Discovery != nil {
		list, _, err := s.cfg.Discovery.Snapshot()
		if err != nil {
			d.DockerErr = err.Error()
		}
		d.Containers = len(list)
		for _, c := range list {
			if c.Running() && siteForContainer(sites, c) == nil && len(c.Ports) > 0 {
				d.Unpublished++
			}
		}
	}
	all, _ := s.st.AuditLog(ctx, 8)
	d.Recent = all
	d.Obs = s.overviewObs(ctx)
	s.render(w, http.StatusOK, "overview", s.page(r, "overview", d))
}

// ---------- history ----------

type historyData struct {
	Versions []store.Version
	Current  int64
	Total    int // stored versions; the page lists the newest
	Keep     int // retention: versions and days, 0 = no limit
	Days     int
}

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	vs, err := s.st.Versions(ctx, 100)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	d := historyData{Versions: vs}
	d.Total, _ = s.st.CountVersions(ctx)
	if st, err := s.st.Settings(ctx); err == nil {
		d.Keep, d.Days = st.HistoryKeep, st.HistoryDays
	}
	if last, err := s.st.LastApplied(ctx); err == nil {
		d.Current = last.ID
	}
	s.render(w, http.StatusOK, "history", s.page(r, "history", d))
}

type versionData struct {
	V       *store.Version
	Diff    []apply.DiffLine
	Current bool
	Flash   string
}

func (s *Server) version(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	v, err := s.st.Version(ctx, id)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	prev := ""
	// previous applied version
	vs, _ := s.st.Versions(ctx, 500)
	for _, x := range vs {
		if x.ID < id && x.Status == "applied" {
			if pv, err := s.st.Version(ctx, x.ID); err == nil {
				prev = pv.Config
			}
			break
		}
	}
	d := versionData{V: v, Diff: apply.Diff(prev, v.Config, 4)}
	if last, err := s.st.LastApplied(ctx); err == nil {
		d.Current = last.ID == v.ID
	}
	if r.URL.Query().Get("rolledback") == "1" {
		d.Flash = T(pickLang(r), "hi.rolled_back")
	}
	s.render(w, http.StatusOK, "version", s.page(r, "history", d))
}

func (s *Server) rollback(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	vid, err := s.cfg.Applier.Rollback(r.Context(), s.actor(r), id)
	if err != nil {
		s.fail(w, r, http.StatusUnprocessableEntity, apply.HumanError(err))
		return
	}
	s.redirect(w, r, "/history/"+strconv.FormatInt(vid, 10)+"?rolledback=1")
}

// ---------- settings ----------

type dnsCheck struct {
	Host string
	IPs  []string
	OK   bool
}

type settingsData struct {
	S           model.Settings
	BaseDomains []model.BaseDomain
	Error       string
	Flash       string
	DNS         []dnsCheck
	TLSF        tlsForm
	Auto        *autopub.Result
}

func (s *Server) settingsData(ctx context.Context) settingsData {
	st, _ := s.st.Settings(ctx)
	bds, _ := s.st.BaseDomains(ctx)
	d := settingsData{S: st, BaseDomains: bds}
	if s.cfg.AutoPublish != nil {
		res := s.cfg.AutoPublish.Last()
		d.Auto = &res
	}
	d.TLSF = s.newTLSForm(ctx, model.TLSChoice{Mode: st.DefaultTLS, CAID: st.DefaultCA, Issuer: st.DefaultIssuer}, false)
	d.TLSF.NoCustom, d.TLSF.Prefix = true, "default_"
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, b := range bds {
		probe := "caddy-panel-dns-check." + b.Domain
		ips, err := net.DefaultResolver.LookupHost(rctx, probe)
		d.DNS = append(d.DNS, dnsCheck{Host: probe, IPs: ips, OK: err == nil && len(ips) > 0})
	}
	return d
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	d := s.settingsData(r.Context())
	if r.URL.Query().Get("saved") == "1" {
		d.Flash = T(pickLang(r), "se.saved")
	}
	s.render(w, http.StatusOK, "settings", s.page(r, "settings", d))
}

func (s *Server) settingsSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st, _ := s.st.Settings(ctx)
	st.Offline = r.FormValue("offline") == "on"
	def := parseTLSChoice(r, "default_")
	st.DefaultTLS, st.DefaultCA, st.DefaultIssuer = def.Mode, def.CAID, def.Issuer
	st.ACMEEmail = strings.TrimSpace(r.FormValue("acme_email"))
	st.ACMEStaging = r.FormValue("acme_staging") == "on"
	st.PanelHost = strings.ToLower(strings.TrimSpace(r.FormValue("panel_host")))
	st.AutomateNames = append([]string(nil), splitList(strings.ToLower(r.FormValue("automate_names")))...)
	st.RootPublishing = r.FormValue("root_publishing") == "on"
	st.RootHost = strings.ToLower(strings.TrimSpace(r.FormValue("root_host")))
	st.ActiveProbe = r.FormValue("active_probe") == "on"
	st.AutoPublish = r.FormValue("auto_publish") == "on"
	st.HTTPPort, _ = strconv.Atoi(r.FormValue("http_port"))
	st.HTTPSPort, _ = strconv.Atoi(r.FormValue("https_port"))
	// Absent fields keep their values: other clients post this form too.
	if r.Form.Has("history_keep") {
		st.HistoryKeep, _ = strconv.Atoi(strings.TrimSpace(r.FormValue("history_keep")))
	}
	if r.Form.Has("history_days") {
		st.HistoryDays, _ = strconv.Atoi(strings.TrimSpace(r.FormValue("history_days")))
	}

	d := s.settingsData(ctx)
	d.S = st
	d.TLSF.Choice, d.TLSF.Offline = def, st.Offline
	p, _ := s.st.PKI(ctx)
	defRes := (&model.Site{}).ResolveTLS(model.Settings{DefaultTLS: def.Mode, DefaultCA: def.CAID, DefaultIssuer: def.Issuer}, &p)
	switch {
	case def.Mode == model.TLSInherit || def.Mode == model.TLSCustom || !def.Mode.Valid():
		d.Error = "Invalid default TLS mode"
	case st.Offline && defRes.NeedsInternet(&p):
		d.Error = T(pickLang(r), "tls.offline_blocked")
	case defRes.CheckRefs(&p) != nil:
		d.Error = defRes.CheckRefs(&p).Error()
	case st.PanelHost != "" && model.ValidHost(st.PanelHost) != nil:
		d.Error = "Invalid panel host"
	case st.RootPublishing && model.ValidHost(st.RootHost) != nil:
		d.Error = "Invalid root host"
	case st.HTTPPort < 1 || st.HTTPPort > 65535 || st.HTTPSPort < 1 || st.HTTPSPort > 65535 || st.HTTPPort == st.HTTPSPort:
		d.Error = "Invalid ports"
	case st.ACMEEmail != "" && !strings.Contains(st.ACMEEmail, "@"):
		d.Error = "Invalid email"
	case st.HistoryKeep < 0 || st.HistoryKeep > 100000 || st.HistoryDays < 0 || st.HistoryDays > 36500:
		d.Error = T(pickLang(r), "se.history_invalid")
	}
	if d.Error == "" {
		_, err := s.cfg.Applier.Change(ctx, s.actor(r), "update settings",
			func(m *model.Desired) error { m.Settings = st; return nil },
			func(ctx context.Context) error { return s.st.SaveSettings(ctx, st) })
		if err != nil {
			d.Error = err.Error()
		}
	}
	if d.Error != "" {
		s.render(w, http.StatusUnprocessableEntity, "settings", s.page(r, "settings", d))
		return
	}
	s.auditLog(r, "settings.save", "global", "")
	if st.AutoPublish && s.cfg.AutoPublish != nil {
		s.cfg.AutoPublish.Reconcile(ctx)
	}
	s.redirect(w, r, "/settings?saved=1")
}

func (s *Server) domainAdd(w http.ResponseWriter, r *http.Request) {
	dom := strings.ToLower(strings.TrimSpace(r.FormValue("domain")))
	err := s.st.AddBaseDomain(r.Context(), model.BaseDomain{Domain: dom, DefaultTLS: model.TLSMode(r.FormValue("default_tls")), IsDefault: r.FormValue("is_default") == "on"})
	if err != nil {
		d := s.settingsData(r.Context())
		d.Error = err.Error()
		s.render(w, http.StatusUnprocessableEntity, "settings", s.page(r, "settings", d))
		return
	}
	s.auditLog(r, "domain.add", dom, "")
	s.redirect(w, r, "/settings")
}

func (s *Server) domainDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.st.DeleteBaseDomain(r.Context(), id); s.dbFailed(w, r, err) {
		return
	}
	s.auditLog(r, "domain.delete", r.PathValue("id"), "")
	s.redirect(w, r, "/settings")
}

// ---------- audit ----------

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	list, err := s.st.AuditLog(r.Context(), 300)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	s.render(w, http.StatusOK, "audit", s.page(r, "audit", list))
}
