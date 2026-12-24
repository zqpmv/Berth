package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/zqpmv/Berth/internal/apply"
	"github.com/zqpmv/Berth/internal/caddycfg"
	"github.com/zqpmv/Berth/internal/model"
	"github.com/zqpmv/Berth/internal/store"
)

type siteRow struct {
	S      model.Site
	EffTLS model.TLSMode
}

type sitesData struct {
	Rows     []siteRow
	Imported string
}

func (s *Server) sites(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st, _ := s.st.Settings(ctx)
	list, err := s.st.Sites(ctx)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	d := sitesData{Imported: r.URL.Query().Get("imported")}
	for _, x := range list {
		d.Rows = append(d.Rows, siteRow{S: x, EffTLS: x.EffectiveTLS(st)})
	}
	s.render(w, http.StatusOK, "sites", s.page(r, "sites", d))
}

type siteStatusData struct {
	Up       bool
	Checked  bool
	Cert     CertInfo
	TLS      bool
	Enabled  bool
	CertSoon bool
}

func (s *Server) siteStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	site, err := s.st.Site(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	st, _ := s.st.Settings(ctx)
	d := siteStatusData{Up: true, Checked: true, Enabled: site.Enabled, TLS: site.EffectiveTLS(st) != model.TLSNone}
	for _, u := range site.Upstreams {
		if !s.cfg.Checker.BackendUp(ctx, u.Dial) {
			d.Up = false
		}
	}
	if d.TLS && site.Enabled && len(site.Hosts) > 0 {
		d.Cert = s.cfg.Checker.Cert(ctx, site.Hosts[0])
		d.CertSoon = d.Cert.RenewalOverdue()
	}
	s.render(w, http.StatusOK, "sites#status", s.page(r, "sites", d))
}

type siteForm struct {
	Site        model.Site
	New         bool
	HostsText   string
	UpsText     string
	Scheme      model.Scheme
	Insecure    bool
	ServerName  string
	Offline     bool
	BaseDomains []model.BaseDomain
	Error       string
	Preview     *apply.Preview
	Caddyfile   string
	Saved       bool
	TLSF        tlsForm
	// Documented values for the handshake options.
	TLSProtocols, TLSCiphers, TLSCurves, ClientAuthModes []string
	// CopyOf is the site a new site is being duplicated from: its rules,
	// headers, proxy, log and access settings are saved with the copy.
	CopyOf string
}

func (s *Server) newSiteForm(ctx context.Context, site model.Site, isNew bool) siteForm {
	st, _ := s.st.Settings(ctx)
	bds, _ := s.st.BaseDomains(ctx)
	f := siteForm{Site: site, New: isNew, HostsText: strings.Join(site.Hosts, "\n"), Offline: st.Offline, BaseDomains: bds, Scheme: model.SchemeHTTP}
	var ups []string
	for _, u := range site.Upstreams {
		ups = append(ups, u.Dial)
	}
	f.UpsText = strings.Join(ups, "\n")
	if len(site.Upstreams) > 0 {
		f.Scheme, f.Insecure, f.ServerName = site.Upstreams[0].Scheme, site.Upstreams[0].InsecureSkipVerify, site.Upstreams[0].TLSServerName
	}
	f.TLSF = s.newTLSForm(ctx, siteChoice(site), true)
	f.TLSProtocols, f.TLSCiphers, f.TLSCurves, f.ClientAuthModes = model.TLSProtocols, model.TLSCiphers, model.TLSCurves, model.ClientAuthModes
	if !isNew {
		p, _ := s.st.PKI(ctx)
		f.Caddyfile = caddycfg.SiteCaddyfile(site, st, p)
	}
	return f
}

func (s *Server) siteNew(w http.ResponseWriter, r *http.Request) {
	f := s.newSiteForm(r.Context(), model.Site{Enabled: true, LANOnly: true, MaintenancePage: true}, true)
	s.render(w, http.StatusOK, "site", s.page(r, "sites", f))
}

func (s *Server) siteEdit(w http.ResponseWriter, r *http.Request) {
	site, err := s.st.Site(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	f := s.newSiteForm(r.Context(), *site, false)
	f.Saved = r.URL.Query().Get("saved") == "1"
	s.render(w, http.StatusOK, "site", s.page(r, "sites", f))
}

func (s *Server) siteCaddyfile(w http.ResponseWriter, r *http.Request) {
	site, err := s.st.Site(r.Context(), r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	st, _ := s.st.Settings(r.Context())
	p, _ := s.st.PKI(r.Context())
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(caddycfg.SiteCaddyfile(*site, st, p)))
}

// parseSite reads the site form. base completes bare subdomains.
func (s *Server) parseSite(r *http.Request, base model.Site) (model.Site, siteForm, error) {
	ctx := r.Context()
	site := base
	site.Name = strings.TrimSpace(r.FormValue("name"))
	site.Enabled = r.FormValue("enabled") == "on"
	setSiteChoice(&site, parseTLSChoice(r, ""))
	site.LANOnly = r.FormValue("lan_only") == "on"
	site.MaintenancePage = r.FormValue("maintenance") == "on"
	site.Opts.OnDemandTLS = r.FormValue("on_demand") == "on" && site.TLSMode != model.TLSNone && site.TLSMode != model.TLSCustom
	// Absent fields keep their values: the publish drawer and the API post
	// this form without the handshake options.
	if r.Form.Has("tls_opts") {
		site.Opts.TLS = model.SiteTLS{
			ProtocolMin: r.FormValue("tls_min"), ProtocolMax: r.FormValue("tls_max"),
			Ciphers: r.Form["tls_ciphers"], Curves: r.Form["tls_curves"],
			ClientAuth:   r.FormValue("client_auth"),
			ClientCAs:    strings.TrimSpace(strings.ReplaceAll(r.FormValue("client_cas"), "\r\n", "\n")),
			PanelClients: r.FormValue("panel_clients") == "on",
		}
	}
	bds, _ := s.st.BaseDomains(ctx)
	site.Hosts = nil
	for _, h := range splitList(r.FormValue("hosts")) {
		h = strings.ToLower(h)
		if !strings.Contains(h, ".") && len(bds) > 0 && net4(h) {
			h = h + "." + bds[0].Domain
		}
		site.Hosts = append(site.Hosts, h)
	}
	scheme := model.Scheme(r.FormValue("scheme"))
	insecure := r.FormValue("insecure") == "on" && scheme == model.SchemeHTTPS
	sni := strings.TrimSpace(r.FormValue("server_name"))
	site.Upstreams = nil
	for _, u := range splitList(r.FormValue("upstreams")) {
		site.Upstreams = append(site.Upstreams, model.Upstream{Dial: u, Scheme: scheme, InsecureSkipVerify: insecure, TLSServerName: sni})
	}
	if site.Name == "" && len(site.Hosts) > 0 {
		site.Name = site.Hosts[0]
	}
	f := s.newSiteForm(ctx, site, base.ID == "")
	if base.ID == "" {
		f.CopyOf = r.FormValue("copy_of")
	}
	f.HostsText, f.UpsText = r.FormValue("hosts"), r.FormValue("upstreams")
	f.Scheme, f.Insecure, f.ServerName = scheme, insecure, sni
	if err := site.Validate(); err != nil {
		return site, f, err
	}
	if err := s.checkTLSChoice(ctx, pickLang(r), siteChoice(site)); err != nil {
		return site, f, err
	}
	for _, h := range site.Hosts {
		if owner, _ := s.st.HostOwner(ctx, h); owner != "" && owner != base.ID {
			return site, f, errors.New(T(pickLang(r), "pub.conflict", h))
		}
	}
	return site, f, nil
}

// net4: a bare label (no dots) that is not an IP gets the base domain.
func net4(h string) bool { return model.ValidHost(h) == nil }

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' || r == ' ' || r == '\r' || r == '\t' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func (s *Server) saveSite(w http.ResponseWriter, r *http.Request, base model.Site, comment string) {
	site, f, err := s.parseSite(r, base)
	if err == nil {
		if site.ID == "" {
			site.ID = uuid.NewString()
		}
		_, err = s.cfg.Applier.Change(r.Context(), s.actor(r), comment+" "+site.Name,
			func(d *model.Desired) error { d.Sites = replaceSite(d.Sites, site); return nil },
			func(ctx context.Context) error { return s.st.SaveSite(ctx, &site) })
		var taken *store.ErrHostTaken
		if errors.As(err, &taken) {
			err = errors.New(T(pickLang(r), "pub.conflict", taken.Host))
		}
	}
	if err != nil {
		f.Error = err.Error()
		s.render(w, http.StatusUnprocessableEntity, "site", s.page(r, "sites", f))
		return
	}
	s.auditLog(r, "site.save", site.Name, strings.Join(site.Hosts, ", "))
	for _, h := range site.Hosts {
		s.cfg.Checker.Forget(h)
	}
	s.redirect(w, r, "/sites/"+site.ID+"?saved=1")
}

func replaceSite(list []model.Site, site model.Site) []model.Site {
	for i := range list {
		if list[i].ID == site.ID {
			list[i] = site
			return list
		}
	}
	return append(list, site)
}

func (s *Server) siteCreate(w http.ResponseWriter, r *http.Request) {
	base, err := s.copyBase(r)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	s.saveSite(w, r, base, "create site")
}

// copyBase is what a new site starts from: nothing, or — when the form was
// opened with Duplicate — the options of the source site. Without them the
// copy would lose its rules and, worse, its access protection (basic auth,
// forward auth, IP allow list) while proxying to the same backend.
func (s *Server) copyBase(r *http.Request) (model.Site, error) {
	id := r.FormValue("copy_of")
	if id == "" {
		return model.Site{}, nil
	}
	src, err := s.st.Site(r.Context(), id)
	if err != nil {
		return model.Site{}, err
	}
	var base model.Site
	raw, err := json.Marshal(src.Opts)
	if err != nil {
		return model.Site{}, err
	}
	// The fragment is rendered for a placeholder host, so the compiled
	// handlers are valid for the copy as they are.
	return base, json.Unmarshal(raw, &base.Opts)
}

func (s *Server) siteUpdate(w http.ResponseWriter, r *http.Request) {
	site, err := s.st.Site(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	s.saveSite(w, r, *site, "update site")
}

func (s *Server) sitePreview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var base model.Site
	if id := r.FormValue("id"); id != "" {
		if x, err := s.st.Site(ctx, id); err == nil {
			base = *x
		}
	} else if b, err := s.copyBase(r); err == nil {
		base = b
	}
	site, f, err := s.parseSite(r, base)
	if err == nil {
		if site.ID == "" {
			site.ID = "preview"
		}
		var d model.Desired
		if d, err = s.cfg.Applier.Desired(ctx); err == nil {
			d.Sites = replaceSite(d.Sites, site)
			f.Preview, err = s.cfg.Applier.Preview(ctx, d)
		}
	}
	if err != nil {
		f.Error = err.Error()
	}
	s.render(w, http.StatusOK, "site#sitepreview", s.page(r, "sites", f))
}

func (s *Server) siteToggle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	site, err := s.st.Site(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	on := !site.Enabled
	action := "disable site "
	if on {
		action = "enable site "
	}
	_, err = s.cfg.Applier.Change(ctx, s.actor(r), action+site.Name,
		func(d *model.Desired) error {
			for i := range d.Sites {
				if d.Sites[i].ID == site.ID {
					d.Sites[i].Enabled = on
				}
			}
			return nil
		},
		func(ctx context.Context) error { return s.st.SetSiteEnabled(ctx, site.ID, on) })
	if err != nil {
		s.fail(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.auditLog(r, "site.toggle", site.Name, strings.TrimSpace(action))
	s.redirect(w, r, "/sites")
}

func (s *Server) siteDuplicate(w http.ResponseWriter, r *http.Request) {
	site, err := s.st.Site(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	cp := *site
	cp.Hosts = append([]string(nil), site.Hosts...)
	cp.ID, cp.Name, cp.Enabled, cp.FromLabels = "", site.Name+" (copy)", false, false
	for i, h := range cp.Hosts {
		label, rest, _ := strings.Cut(h, ".")
		cp.Hosts[i] = label + "-copy." + rest
	}
	f := s.newSiteForm(r.Context(), cp, true)
	f.CopyOf = site.ID
	s.render(w, http.StatusOK, "site", s.page(r, "sites", f))
}

func (s *Server) siteDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	site, err := s.st.Site(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	_, err = s.cfg.Applier.Change(ctx, s.actor(r), "delete site "+site.Name,
		func(d *model.Desired) error {
			out := d.Sites[:0]
			for _, x := range d.Sites {
				if x.ID != site.ID {
					out = append(out, x)
				}
			}
			d.Sites = out
			return nil
		},
		func(ctx context.Context) error { return s.st.DeleteSite(ctx, site.ID) })
	if err != nil {
		s.fail(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.auditLog(r, "site.delete", site.Name, strings.Join(site.Hosts, ", "))
	s.redirect(w, r, "/sites")
}
