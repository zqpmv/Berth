package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/caddy-panel/caddy-panel/internal/apply"
	"github.com/caddy-panel/caddy-panel/internal/discovery"
	"github.com/caddy-panel/caddy-panel/internal/model"
	"github.com/caddy-panel/caddy-panel/internal/store"
)

type containerRow struct {
	C        discovery.Container
	Site     *model.Site
	WebPorts []discovery.Port
	Shared   bool
}

type containersData struct {
	Rows     []containerRow
	Projects []string
	Q, F, P  string
	Updated  time.Time
	Err      string
	NoDocker bool
	Total    int
}

func siteForContainer(sites []model.Site, c discovery.Container) *model.Site {
	for i := range sites {
		s := &sites[i]
		if s.ContainerName != "" && s.ContainerName == c.Name {
			return s
		}
		for _, u := range s.Upstreams {
			if h, _, _ := net.SplitHostPort(u.Dial); h == c.Name || (c.Service != "" && h == c.Service && s.ContainerName == "") {
				return s
			}
		}
	}
	return nil
}

func (s *Server) containersData(r *http.Request) containersData {
	d := containersData{Q: strings.TrimSpace(r.FormValue("q")), F: r.FormValue("f"), P: r.FormValue("p")}
	if s.cfg.Discovery == nil {
		d.NoDocker = true
		return d
	}
	list, updated, err := s.cfg.Discovery.Snapshot()
	d.Updated, d.Total = updated, len(list)
	if err != nil {
		d.Err = err.Error()
	}
	sites, _ := s.st.Sites(r.Context())
	projects := map[string]bool{}
	q := strings.ToLower(d.Q)
	for _, c := range list {
		if c.Project != "" {
			projects[c.Project] = true
		}
		row := containerRow{C: c, Site: siteForContainer(sites, c), WebPorts: discovery.WebPorts(c), Shared: c.InNetwork(s.cfg.CaddyNetwork)}
		if d.P != "" && c.Project != d.P {
			continue
		}
		if d.F == "pub" && row.Site == nil || d.F == "unpub" && row.Site != nil {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(c.Name+" "+c.Image+" "+c.Project+" "+c.Service), q) {
			continue
		}
		d.Rows = append(d.Rows, row)
	}
	for p := range projects {
		d.Projects = append(d.Projects, p)
	}
	sortStrings(d.Projects)
	return d
}

func (s *Server) containers(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "containers", s.page(r, "containers", s.containersData(r)))
}

func (s *Server) containersTable(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "containers#table", s.page(r, "containers", s.containersData(r)))
}

// events streams "containers" ticks to the browser (HTMX SSE extension).
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok || s.cfg.Discovery == nil {
		http.Error(w, "streaming unsupported", http.StatusNotImplemented)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, cancel := s.cfg.Discovery.Subscribe()
	defer cancel()
	fmt.Fprint(w, ": connected\n\n")
	fl.Flush()
	hb := time.NewTicker(25 * time.Second)
	defer hb.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ch:
			fmt.Fprintf(w, "event: containers\ndata: %d\n\n", time.Now().Unix())
			fl.Flush()
		case <-hb.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

type publishData struct {
	C           discovery.Container
	Ports       []discovery.Port
	Port        int
	Scheme      model.Scheme
	Subdomain   string
	Base        string
	BaseDomains []model.BaseDomain
	TLS         model.TLSChoice
	TLSF        tlsForm
	EffTLS      model.TLSMode
	LANOnly     bool
	Insecure    bool
	Maintenance bool
	Shared      bool
	Offline     bool
	Host        string
	Dial        string
	Existing    *model.Site
	Error       string
	Preview     *apply.Preview
	URL         string
	CanConnect  bool
}

func (s *Server) container(w http.ResponseWriter, r *http.Request) (discovery.Container, bool) {
	if s.cfg.Discovery == nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return discovery.Container{}, false
	}
	c, ok := s.cfg.Discovery.Get(r.PathValue("id"))
	if !ok {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
	}
	return c, ok
}

func (s *Server) publishDefaults(ctx context.Context, c discovery.Container) publishData {
	st, _ := s.st.Settings(ctx)
	bds, _ := s.st.BaseDomains(ctx)
	sites, _ := s.st.Sites(ctx)
	d := publishData{C: c, Ports: discovery.WebPorts(c), Subdomain: discovery.DefaultSubdomain(c), BaseDomains: bds,
		LANOnly: true, Shared: c.InNetwork(s.cfg.CaddyNetwork), Offline: st.Offline,
		Maintenance: true, Scheme: model.SchemeHTTP, Existing: siteForContainer(sites, c),
		CanConnect: s.cfg.Discovery != nil && s.cfg.Discovery.Provider().CanWrite()}
	if len(d.Ports) == 0 {
		d.Ports = c.Ports
	}
	if p, ok := discovery.BestPort(c); ok {
		d.Port = p.Port
		if p.Protocol == discovery.ProtoHTTPS {
			d.Scheme, d.Insecure = model.SchemeHTTPS, true
		}
	}
	if _, _, sch := discovery.LabelHints(c.Labels); sch == "https" {
		d.Scheme = model.SchemeHTTPS
	}
	if len(bds) > 0 {
		d.Base = bds[0].Domain
		d.TLS.Mode = bds[0].DefaultTLS
	}
	return d
}

func (s *Server) publishForm(w http.ResponseWriter, r *http.Request) {
	c, ok := s.container(w, r)
	if !ok {
		return
	}
	d := s.publishDefaults(r.Context(), c)
	s.fillPublish(r.Context(), &d)
	s.render(w, http.StatusOK, "containers#drawer", s.page(r, "containers", d))
}

// fillPublish computes derived fields (host, dial, effective TLS).
func (s *Server) fillPublish(ctx context.Context, d *publishData) {
	st, _ := s.st.Settings(ctx)
	d.Host = d.Subdomain
	if d.Base != "" {
		d.Host = d.Subdomain + "." + d.Base
	}
	d.Dial = fmt.Sprintf("%s:%d", d.C.Name, d.Port)
	tmp := model.Site{}
	setSiteChoice(&tmp, d.TLS)
	p, _ := s.st.PKI(ctx)
	d.EffTLS = tmp.ResolveTLS(st, &p).Mode
	d.TLSF = s.newTLSForm(ctx, d.TLS, true)
	scheme := "https://"
	if d.EffTLS == model.TLSNone {
		scheme = "http://"
	}
	d.URL = scheme + d.Host
}

func (s *Server) parsePublish(r *http.Request, c discovery.Container) (publishData, *model.Site, error) {
	lang := pickLang(r)
	d := s.publishDefaults(r.Context(), c)
	d.Subdomain = model.SanitizeLabel(strings.TrimSpace(r.FormValue("subdomain")))
	d.Base = strings.TrimSpace(r.FormValue("base"))
	d.Port, _ = strconv.Atoi(r.FormValue("port"))
	d.Scheme = model.Scheme(r.FormValue("scheme"))
	d.TLS = parseTLSChoice(r, "")
	d.LANOnly = r.FormValue("lan_only") == "on"
	d.Insecure = r.FormValue("insecure") == "on"
	d.Maintenance = r.FormValue("maintenance") == "on"
	validBase := d.Base == ""
	for _, b := range d.BaseDomains {
		validBase = validBase || b.Domain == d.Base
	}
	s.fillPublish(r.Context(), &d)
	if d.Port <= 0 || d.Port > 65535 {
		return d, nil, errors.New(T(lang, "pub.port_required"))
	}
	if !validBase {
		return d, nil, errors.New("unknown base domain")
	}
	site := &model.Site{
		ID:   uuid.NewString(),
		Name: c.Name, Hosts: []string{d.Host}, Enabled: true, LANOnly: d.LANOnly,
		MaintenancePage: d.Maintenance, ContainerName: c.Name,
		Upstreams: []model.Upstream{{Dial: d.Dial, Scheme: d.Scheme, InsecureSkipVerify: d.Scheme == model.SchemeHTTPS && d.Insecure}},
	}
	setSiteChoice(site, d.TLS)
	if err := site.Validate(); err != nil {
		return d, nil, err
	}
	if err := s.checkTLSChoice(r.Context(), lang, d.TLS); err != nil {
		return d, nil, err
	}
	if owner, _ := s.st.HostOwner(r.Context(), d.Host); owner != "" {
		return d, nil, errors.New(T(lang, "pub.conflict", d.Host))
	}
	return d, site, nil
}

func (s *Server) publishPreview(w http.ResponseWriter, r *http.Request) {
	c, ok := s.container(w, r)
	if !ok {
		return
	}
	d, site, err := s.parsePublish(r, c)
	if err == nil {
		var desired model.Desired
		if desired, err = s.cfg.Applier.Desired(r.Context()); err == nil {
			site.ID = "preview"
			desired.Sites = append(desired.Sites, *site)
			d.Preview, err = s.cfg.Applier.Preview(r.Context(), desired)
		}
	}
	if err != nil {
		d.Error = err.Error()
	}
	s.render(w, http.StatusOK, "containers#pubpreview", s.page(r, "containers", d))
}

func (s *Server) publishSubmit(w http.ResponseWriter, r *http.Request) {
	c, ok := s.container(w, r)
	if !ok {
		return
	}
	d, site, err := s.parsePublish(r, c)
	if err == nil {
		_, err = s.cfg.Applier.Change(r.Context(), s.actor(r), "publish "+d.Host,
			func(m *model.Desired) error { m.Sites = append(m.Sites, *site); return nil },
			func(ctx context.Context) error { return s.st.SaveSite(ctx, site) })
		var taken *store.ErrHostTaken
		if errors.As(err, &taken) {
			err = errors.New(T(pickLang(r), "pub.conflict", taken.Host))
		}
	}
	if err != nil {
		d.Error = err.Error()
		s.render(w, http.StatusUnprocessableEntity, "containers#drawer", s.page(r, "containers", d))
		return
	}
	s.auditLog(r, "site.publish", d.Host, d.Dial)
	s.cfg.Checker.Forget(d.Host, d.Dial)
	s.cfg.Discovery.Refresh()
	w.Header().Set("HX-Trigger", "containers-changed")
	s.render(w, http.StatusOK, "containers#done", s.page(r, "containers", d))
}

func (s *Server) connectNetwork(w http.ResponseWriter, r *http.Request) {
	c, ok := s.container(w, r)
	if !ok {
		return
	}
	if err := s.cfg.Discovery.Provider().Connect(r.Context(), c.ID, s.cfg.CaddyNetwork); err != nil {
		s.fail(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.auditLog(r, "container.connect", c.Name, s.cfg.CaddyNetwork)
	s.cfg.Discovery.Refresh()
	w.Header().Set("HX-Trigger", "containers-changed")
	w.WriteHeader(http.StatusNoContent)
}

func sortStrings(a []string) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}
