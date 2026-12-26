package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/zqpmv/Berth/internal/apply"
	"github.com/zqpmv/Berth/internal/auth"
	"github.com/zqpmv/Berth/internal/discovery"
	"github.com/zqpmv/Berth/internal/model"
	"github.com/zqpmv/Berth/internal/store"
)

// REST API (/api/v1). Authentication: "Authorization: Bearer berth_…" with a
// token from the Account page. The token's role is capped by its owner's.
// Every change goes through the same validation and config versions as the
// web pages.

// apiRoute is one documented endpoint; the OpenAPI document is built from
// this table, so the two cannot drift apart.
type apiRoute struct {
	Method, Path, Role, Summary, Tag string
	Body, Resp                       string // schema names
	h                                http.HandlerFunc
}

func (s *Server) apiTable() []apiRoute {
	view, edit, admin := auth.RoleViewer, auth.RoleEditor, auth.RoleAdmin
	return []apiRoute{
		{"GET", "/api/v1/status", view, "Caddy and panel status", "system", "", "Status", s.apiStatus},
		{"GET", "/api/v1/me", view, "The token's user and effective role", "system", "", "Me", s.apiMe},
		{"GET", "/api/v1/sites", view, "List sites", "sites", "", "SiteList", s.apiSites},
		{"POST", "/api/v1/sites", edit, "Create a site", "sites", "SiteInput", "Site", s.apiSiteCreate},
		{"GET", "/api/v1/sites/{id}", view, "Get a site", "sites", "", "Site", s.apiSite},
		{"PUT", "/api/v1/sites/{id}", edit, "Replace a site's settings", "sites", "SiteInput", "Site", s.apiSiteUpdate},
		{"DELETE", "/api/v1/sites/{id}", edit, "Delete a site", "sites", "", "Change", s.apiSiteDelete},
		{"POST", "/api/v1/sites/{id}/enable", edit, "Enable a site", "sites", "", "Change", s.apiSiteEnable},
		{"POST", "/api/v1/sites/{id}/disable", edit, "Disable a site (keeps it)", "sites", "", "Change", s.apiSiteDisable},
		{"GET", "/api/v1/containers", view, "Discovered containers", "containers", "", "ContainerList", s.apiContainers},
		{"POST", "/api/v1/containers/{id}/publish", edit, "Publish a container", "containers", "PublishInput", "Site", s.apiPublish},
		{"GET", "/api/v1/versions", view, "Config versions, newest first", "versions", "", "VersionList", s.apiVersions},
		{"POST", "/api/v1/versions/{id}/rollback", admin, "Roll back to a version", "versions", "", "Change", s.apiRollback},
		{"GET", "/api/v1/audit", admin, "Audit log, newest first", "system", "", "AuditList", s.apiAudit},
		{"GET", "/api/v1/backups", admin, "Backup files", "backups", "", "BackupList", s.apiBackups},
		{"POST", "/api/v1/backups", admin, "Create a backup now (scheduled password)", "backups", "", "Backup", s.apiBackupCreate},
		{"GET", "/api/v1/client-certs", admin, "Client certificates issued by the panel", "client-certs", "", "ClientCertList", s.apiClientCerts},
		{"POST", "/api/v1/client-certs", admin, "Issue a client certificate; the key and the files are returned once", "client-certs", "ClientCertInput", "ClientCertIssued", s.apiClientIssue},
		{"POST", "/api/v1/client-certs/{id}/reissue", admin, "Issue a certificate with the same name and term in place of this one, which is revoked", "client-certs", "", "ClientCertIssued", s.apiClientReissue},
		{"POST", "/api/v1/client-certs/{id}/revoke", admin, "Revoke a client certificate", "client-certs", "", "Change", s.apiClientRevoke},
		{"DELETE", "/api/v1/client-certs/{id}", admin, "Remove a revoked or expired certificate from the list", "client-certs", "", "Change", s.apiClientDelete},
		{"POST", "/api/v1/client-certs/ca/rotate", admin, "Replace the client authority; revokes every issued certificate unless keep_issued is set", "client-certs", "ClientCARotateInput", "ClientCARotated", s.apiClientCARotate},
	}
}

func (s *Server) apiRoutes(m *http.ServeMux) {
	for _, rt := range s.apiTable() {
		m.Handle(rt.Method+" "+rt.Path, s.apiAuth(rt.Role, rt.h))
	}
	m.HandleFunc("GET /api/openapi.json", s.apiSpec)
	m.HandleFunc("GET /api/docs", s.apiDocs)
	// Unknown API paths answer JSON, not the HTML 404 page.
	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		apiErr(w, http.StatusNotFound, "no such endpoint")
	})
}

func (s *Server) apiAuth(role string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := currentUser(r)
		if u == nil || !isAPI(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="berth"`)
			apiErr(w, http.StatusUnauthorized, "a valid bearer token is required")
			return
		}
		if !auth.RoleAtLeast(u.Role, role) {
			apiErr(w, http.StatusForbidden, "this needs the "+role+" role")
			return
		}
		next(w, r)
	})
}

func apiJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v) // the status line is already out; nothing left to report to
}

func apiErr(w http.ResponseWriter, status int, msg string) {
	apiJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

// apiChangeErr turns an apply error into a status: config refused by Caddy
// or validation → 422.
func apiChangeErr(w http.ResponseWriter, err error) {
	var taken *store.ErrHostTaken
	var ce *apply.CompileError
	switch {
	case errors.As(err, &taken):
		apiErr(w, http.StatusConflict, err.Error())
	case errors.As(err, &ce):
		apiErr(w, http.StatusUnprocessableEntity, ce.Msg)
	default:
		apiErr(w, http.StatusUnprocessableEntity, apply.HumanError(err))
	}
}

// ---------- system ----------

type apiStatusResp struct {
	Caddy struct {
		Reachable bool      `json:"reachable"`
		InSync    bool      `json:"in_sync"`
		Version   string    `json:"version"`
		LastApply time.Time `json:"last_apply"`
		LastError string    `json:"last_error,omitempty"`
	} `json:"caddy"`
	Sites      int `json:"sites"`
	SitesOn    int `json:"sites_enabled"`
	Containers int `json:"containers"`
}

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	st := s.cfg.Applier.Status()
	var out apiStatusResp
	out.Caddy.Reachable, out.Caddy.InSync, out.Caddy.Version = st.Reachable, st.InSync, st.Version
	out.Caddy.LastApply, out.Caddy.LastError = st.LastApply, st.LastError
	sites, _ := s.st.Sites(r.Context())
	out.Sites = len(sites)
	for _, x := range sites {
		if x.Enabled {
			out.SitesOn++
		}
	}
	if s.cfg.Discovery != nil {
		list, _, _ := s.cfg.Discovery.Snapshot()
		out.Containers = len(list)
	}
	apiJSON(w, http.StatusOK, out)
}

func (s *Server) apiMe(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	out := map[string]any{"username": u.Username, "role": u.Role}
	if t, ok := r.Context().Value(ctxToken).(*store.APIToken); ok {
		out["token"] = map[string]any{"name": t.Name, "prefix": t.Prefix, "role": t.Role, "expires_at": t.ExpiresAt}
	}
	apiJSON(w, http.StatusOK, out)
}

func (s *Server) apiAudit(w http.ResponseWriter, r *http.Request) {
	n := limitParam(r, 100, 1000)
	list, err := s.st.AuditLog(r.Context(), n)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type entry struct {
		ID        int64     `json:"id"`
		TS        time.Time `json:"ts"`
		Username  string    `json:"username"`
		IP        string    `json:"ip"`
		Action    string    `json:"action"`
		Target    string    `json:"target"`
		Details   string    `json:"details,omitempty"`
		VersionID *int64    `json:"version_id,omitempty"`
	}
	out := []entry{}
	for _, e := range list {
		out = append(out, entry{e.ID, e.TS, e.Username, e.IP, e.Action, e.Target, e.Details, e.VersionID})
	}
	apiJSON(w, http.StatusOK, out)
}

func limitParam(r *http.Request, def, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || n <= 0 {
		return def
	}
	return min(n, max)
}

// ---------- sites ----------

// siteInput is what the API accepts for a site. Fields the panel manages
// (ID, timestamps, container binding, compiled fragment) are not settable.
type siteInput struct {
	Name             string             `json:"name"`
	Hosts            []string           `json:"hosts"`
	Upstreams        []model.Upstream   `json:"upstreams"`
	TLSMode          model.TLSMode      `json:"tls_mode"`
	CAID             string             `json:"ca_id"`
	IssuerID         string             `json:"issuer_id"`
	CertID           string             `json:"cert_id"`
	FallbackInternal bool               `json:"fallback_internal"`
	LANOnly          bool               `json:"lan_only"`
	Enabled          *bool              `json:"enabled"`
	MaintenancePage  bool               `json:"maintenance_page"`
	Opts             *model.SiteOptions `json:"opts"`
}

func (in siteInput) apply(site *model.Site) {
	site.Name, site.Hosts, site.Upstreams = strings.TrimSpace(in.Name), nil, in.Upstreams
	for _, h := range in.Hosts {
		site.Hosts = append(site.Hosts, strings.ToLower(strings.TrimSpace(h)))
	}
	if site.Name == "" && len(site.Hosts) > 0 {
		site.Name = site.Hosts[0]
	}
	setSiteChoice(site, model.TLSChoice{Mode: in.TLSMode, CAID: in.CAID, Issuer: in.IssuerID, Cert: in.CertID, Fallback: in.FallbackInternal})
	site.LANOnly, site.MaintenancePage = in.LANOnly, in.MaintenancePage
	site.Enabled = in.Enabled == nil || *in.Enabled
	if in.Opts != nil {
		site.Opts = *in.Opts
		site.Opts.Compiled = nil
	}
}

// putSite validates, compiles and applies a site like the web forms do.
func (s *Server) putSite(r *http.Request, site model.Site, comment string) (model.Site, int, error) {
	ctx := r.Context()
	if site.TLSMode == "" {
		site.TLSMode = model.TLSInherit
	}
	if err := site.Validate(); err != nil {
		return site, http.StatusUnprocessableEntity, err
	}
	if err := s.checkTLSChoice(ctx, "en", siteChoice(site)); err != nil {
		return site, http.StatusUnprocessableEntity, err
	}
	// basic_auth hashes are stored secrets: the API may keep or drop the
	// site's users, never point one at another stored secret.
	own := map[string]bool{}
	if old, _ := s.st.Site(ctx, site.ID); old != nil {
		for _, u := range old.Opts.Access.BasicAuth {
			own[u.HashBlob] = true
		}
	}
	for _, u := range site.Opts.Access.BasicAuth {
		if !own[u.HashBlob] {
			return site, http.StatusUnprocessableEntity,
				fmt.Errorf("basic_auth user %s: hash_blob must belong to one of this site's existing users (passwords are set in the panel)", u.Name)
		}
	}
	for _, h := range site.Hosts {
		if owner, _ := s.st.HostOwner(ctx, h); owner != "" && owner != site.ID {
			return site, http.StatusConflict, fmt.Errorf("host %s is already used by another site", h)
		}
	}
	if site.Opts.HasFragment() {
		snippets, _ := s.st.Snippets(ctx)
		if _, err := s.cfg.Applier.Compile(ctx, &site, snippets); err != nil {
			return site, http.StatusUnprocessableEntity, err
		}
	}
	_, err := s.cfg.Applier.Change(ctx, s.actor(r), comment+" "+site.Name,
		func(d *model.Desired) error { d.Sites = replaceSite(d.Sites, site); return nil },
		func(ctx context.Context) error { return s.st.SaveSite(ctx, &site) })
	if err != nil {
		return site, 0, err
	}
	s.auditLog(r, "site.save", site.Name, "api: "+strings.Join(site.Hosts, ", "))
	for _, h := range site.Hosts {
		s.cfg.Checker.Forget(h)
	}
	saved, _ := s.st.Site(ctx, site.ID)
	if saved != nil {
		site = *saved
	}
	return site, http.StatusOK, nil
}

func (s *Server) apiSites(w http.ResponseWriter, r *http.Request) {
	list, err := s.st.Sites(r.Context())
	if err != nil {
		apiErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []model.Site{}
	}
	apiJSON(w, http.StatusOK, list)
}

func (s *Server) apiSite(w http.ResponseWriter, r *http.Request) {
	site, err := s.st.Site(r.Context(), r.PathValue("id"))
	if err != nil {
		apiErr(w, http.StatusNotFound, "site not found")
		return
	}
	apiJSON(w, http.StatusOK, site)
}

func (s *Server) apiSiteCreate(w http.ResponseWriter, r *http.Request) {
	var in siteInput
	if err := decodeJSON(r, &in); err != nil {
		apiErr(w, http.StatusBadRequest, err.Error())
		return
	}
	site := model.Site{ID: uuid.NewString()}
	in.apply(&site)
	saved, code, err := s.putSite(r, site, "create site")
	if err != nil {
		if code != 0 {
			apiErr(w, code, err.Error())
		} else {
			apiChangeErr(w, err)
		}
		return
	}
	w.Header().Set("Location", "/api/v1/sites/"+saved.ID)
	apiJSON(w, http.StatusCreated, saved)
}

func (s *Server) apiSiteUpdate(w http.ResponseWriter, r *http.Request) {
	cur, err := s.st.Site(r.Context(), r.PathValue("id"))
	if err != nil {
		apiErr(w, http.StatusNotFound, "site not found")
		return
	}
	var in siteInput
	if err := decodeJSON(r, &in); err != nil {
		apiErr(w, http.StatusBadRequest, err.Error())
		return
	}
	site := *cur
	in.apply(&site)
	saved, code, err := s.putSite(r, site, "update site")
	if err != nil {
		if code != 0 {
			apiErr(w, code, err.Error())
		} else {
			apiChangeErr(w, err)
		}
		return
	}
	apiJSON(w, http.StatusOK, saved)
}

type changeResp struct {
	OK      bool  `json:"ok"`
	Version int64 `json:"version,omitempty"`
}

func (s *Server) apiSiteDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	site, err := s.st.Site(ctx, r.PathValue("id"))
	if err != nil {
		apiErr(w, http.StatusNotFound, "site not found")
		return
	}
	vid, err := s.cfg.Applier.Change(ctx, s.actor(r), "delete site "+site.Name,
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
		apiChangeErr(w, err)
		return
	}
	s.auditLog(r, "site.delete", site.Name, "api")
	apiJSON(w, http.StatusOK, changeResp{true, vid})
}

func (s *Server) apiSiteEnable(w http.ResponseWriter, r *http.Request)  { s.apiToggle(w, r, true) }
func (s *Server) apiSiteDisable(w http.ResponseWriter, r *http.Request) { s.apiToggle(w, r, false) }

func (s *Server) apiToggle(w http.ResponseWriter, r *http.Request, on bool) {
	ctx := r.Context()
	site, err := s.st.Site(ctx, r.PathValue("id"))
	if err != nil {
		apiErr(w, http.StatusNotFound, "site not found")
		return
	}
	action := map[bool]string{true: "enable site ", false: "disable site "}[on]
	vid, err := s.cfg.Applier.Change(ctx, s.actor(r), action+site.Name,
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
		apiChangeErr(w, err)
		return
	}
	s.auditLog(r, "site.toggle", site.Name, "api: "+strings.TrimSpace(action))
	apiJSON(w, http.StatusOK, changeResp{true, vid})
}

// ---------- containers ----------

func (s *Server) apiContainers(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Discovery == nil {
		apiJSON(w, http.StatusOK, []any{})
		return
	}
	list, _, err := s.cfg.Discovery.Snapshot()
	if err != nil {
		apiErr(w, http.StatusBadGateway, err.Error())
		return
	}
	sites, _ := s.st.Sites(r.Context())
	type row struct {
		ID        string            `json:"id"`
		Name      string            `json:"name"`
		Image     string            `json:"image"`
		State     string            `json:"state"`
		Project   string            `json:"project,omitempty"`
		Service   string            `json:"service,omitempty"`
		Networks  map[string]string `json:"networks"`
		Ports     []int             `json:"web_ports"`
		Shared    bool              `json:"shares_caddy_network"`
		Published string            `json:"site_id,omitempty"`
	}
	out := []row{}
	for _, c := range list {
		x := row{ID: c.ID, Name: c.Name, Image: c.Image, State: c.State, Project: c.Project, Service: c.Service,
			Networks: c.Networks, Shared: c.InNetwork(s.cfg.CaddyNetwork), Ports: []int{}}
		for _, p := range discovery.WebPorts(c) {
			x.Ports = append(x.Ports, p.Port)
		}
		if site := siteForContainer(sites, c); site != nil {
			x.Published = site.ID
		}
		out = append(out, x)
	}
	apiJSON(w, http.StatusOK, out)
}

type publishInput struct {
	Port      int           `json:"port"`
	Subdomain string        `json:"subdomain"`
	Base      string        `json:"base"`
	Scheme    model.Scheme  `json:"scheme"`
	TLSMode   model.TLSMode `json:"tls_mode"`
	CAID      string        `json:"ca_id"`
	IssuerID  string        `json:"issuer_id"`
	LANOnly   *bool         `json:"lan_only"`
	Insecure  bool          `json:"insecure_skip_verify"`
}

// apiPublish fills the publish form from JSON and reuses its logic, so the
// API and the drawer pick ports and names the same way.
func (s *Server) apiPublish(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Discovery == nil {
		apiErr(w, http.StatusNotFound, "container discovery is not configured")
		return
	}
	c, ok := s.cfg.Discovery.Get(r.PathValue("id"))
	if !ok {
		apiErr(w, http.StatusNotFound, "container not found")
		return
	}
	var in publishInput
	if err := decodeJSON(r, &in); err != nil {
		apiErr(w, http.StatusBadRequest, err.Error())
		return
	}
	def := s.publishDefaults(r.Context(), c)
	f := url.Values{}
	set := func(k, v, d string) {
		if v == "" {
			v = d
		}
		f.Set(k, v)
	}
	set("port", itoaIf(in.Port), itoaIf(def.Port))
	set("subdomain", in.Subdomain, def.Subdomain)
	set("base", in.Base, def.Base)
	set("scheme", string(in.Scheme), string(def.Scheme))
	set("tls", string(in.TLSMode), string(model.TLSInherit))
	f.Set("ca_id", in.CAID)
	if in.TLSMode == model.TLSLocalACME {
		f.Set("issuer_local", in.IssuerID)
	} else {
		f.Set("issuer_public", in.IssuerID)
	}
	if in.LANOnly == nil || *in.LANOnly {
		f.Set("lan_only", "on")
	}
	if in.Insecure {
		f.Set("insecure", "on")
	}
	f.Set("maintenance", "on")
	r.Form, r.PostForm = f, f
	d, site, err := s.parsePublish(r, c)
	if err != nil {
		apiErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	_, err = s.cfg.Applier.Change(r.Context(), s.actor(r), "publish "+d.Host,
		func(m *model.Desired) error { m.Sites = append(m.Sites, *site); return nil },
		func(ctx context.Context) error { return s.st.SaveSite(ctx, site) })
	if err != nil {
		apiChangeErr(w, err)
		return
	}
	s.auditLog(r, "site.publish", d.Host, "api: "+d.Dial)
	s.cfg.Checker.Forget(d.Host, d.Dial)
	s.cfg.Discovery.Refresh()
	saved, _ := s.st.Site(r.Context(), site.ID)
	apiJSON(w, http.StatusCreated, saved)
}

func itoaIf(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// ---------- versions ----------

func (s *Server) apiVersions(w http.ResponseWriter, r *http.Request) {
	list, err := s.st.Versions(r.Context(), limitParam(r, 50, 500))
	if err != nil {
		apiErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type row struct {
		ID        int64     `json:"id"`
		CreatedAt time.Time `json:"created_at"`
		Username  string    `json:"username"`
		Comment   string    `json:"comment"`
		Status    string    `json:"status"`
		Error     string    `json:"error,omitempty"`
		SHA256    string    `json:"sha256"`
	}
	out := []row{}
	for _, v := range list {
		out = append(out, row{v.ID, v.CreatedAt, v.Username, v.Comment, v.Status, v.Error, v.SHA256})
	}
	apiJSON(w, http.StatusOK, out)
}

func (s *Server) apiRollback(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	vid, err := s.cfg.Applier.Rollback(r.Context(), s.actor(r), id)
	if err != nil {
		apiChangeErr(w, err)
		return
	}
	apiJSON(w, http.StatusOK, changeResp{true, vid})
}
