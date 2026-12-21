package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/caddy-panel/caddy-panel/internal/model"
	"github.com/caddy-panel/caddy-panel/internal/secret"
)

// invCert is one certificate found in Caddy's storage.
type invCert struct {
	Names     []string
	Issuer    string // issuer CN
	Source    string // storage folder: CA directory key or "local"
	NotBefore time.Time
	NotAfter  time.Time
	Status    string // ok | renewing | expired
	Site      string
	Wildcard  bool
}

// scanStorage reads <storage>/certificates/<issuer>/<name>/<name>.crt (Caddy's
// file storage layout). Read-only.
func scanStorage(dir string, siteOf map[string]string) ([]invCert, error) {
	root := filepath.Join(dir, "certificates")
	issuers, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []invCert
	now := time.Now()
	for _, is := range issuers {
		if !is.IsDir() {
			continue
		}
		names, _ := os.ReadDir(filepath.Join(root, is.Name()))
		for _, n := range names {
			if !n.IsDir() {
				continue
			}
			path := filepath.Join(root, is.Name(), n.Name(), n.Name()+".crt")
			b, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			certs, err := parseCerts(b)
			if err != nil {
				continue
			}
			c := certs[0]
			ic := invCert{Names: certNames(c), Issuer: c.Issuer.CommonName, Source: is.Name(),
				NotBefore: c.NotBefore, NotAfter: c.NotAfter, Status: "ok"}
			life := c.NotAfter.Sub(c.NotBefore)
			switch left := c.NotAfter.Sub(now); {
			case left <= 0:
				ic.Status = "expired"
			case left < life/3: // Caddy's default renewal window
				ic.Status = "renewing"
			}
			for _, name := range ic.Names {
				if strings.HasPrefix(name, "*.") {
					ic.Wildcard = true
				}
				if s, ok := siteOf[name]; ok && ic.Site == "" {
					ic.Site = s
				}
			}
			out = append(out, ic)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Names[0] != out[j].Names[0] {
			return out[i].Names[0] < out[j].Names[0]
		}
		return out[i].NotAfter.After(out[j].NotAfter)
	})
	return out, nil
}

type customRow struct {
	C       model.CustomCert
	UsedBy  []string
	Soon    bool
	Expired bool
}

type wildcardRow struct {
	W     model.Wildcard
	Label string
}

type certsData struct {
	Inventory   []invCert
	InvErr      string
	StorageDir  string
	Custom      []customRow
	WarnDays    int
	Wildcards   []wildcardRow
	BaseDomains []model.BaseDomain
	WTLS        tlsForm
	CanSecrets  bool
	Flash       string
	Error       string
}

func (s *Server) certsData(ctx context.Context) certsData {
	st, _ := s.st.Settings(ctx)
	p, _ := s.st.PKI(ctx)
	sites, _ := s.st.Sites(ctx)
	bds, _ := s.st.BaseDomains(ctx)
	siteOf := map[string]string{}
	for _, x := range sites {
		for _, h := range x.Hosts {
			siteOf[h] = x.Name
		}
	}
	d := certsData{StorageDir: s.cfg.StorageDir, WarnDays: p.CertWarnDays, BaseDomains: bds,
		CanSecrets: s.cfg.Applier.CanStoreSecrets()}
	if d.WarnDays <= 0 {
		d.WarnDays = 14
	}
	if s.cfg.StorageDir != "" {
		inv, err := scanStorage(s.cfg.StorageDir, siteOf)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			d.InvErr = err.Error()
		}
		d.Inventory = inv
	}
	use := usage(sites, st, p)
	now := time.Now()
	for _, c := range p.Certs {
		d.Custom = append(d.Custom, customRow{C: c, UsedBy: use["cert:"+c.ID],
			Expired: c.NotAfter.Before(now), Soon: c.NotAfter.Before(now.Add(time.Duration(d.WarnDays) * 24 * time.Hour))})
	}
	for _, w := range p.Wildcards {
		label := string(w.Mode)
		switch w.Mode {
		case model.TLSInternal:
			label = "CA " + orStr(w.CAID, model.LocalCAID)
		default:
			if i := p.Issuer(w.Issuer); i != nil {
				label = i.Name
			}
		}
		d.Wildcards = append(d.Wildcards, wildcardRow{W: w, Label: label})
	}
	d.WTLS = s.newTLSForm(ctx, model.TLSChoice{Mode: model.TLSInternal}, false)
	d.WTLS.NoCustom, d.WTLS.Prefix = true, "w_"
	return d
}

func orStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func (s *Server) certs(w http.ResponseWriter, r *http.Request) {
	d := s.certsData(r.Context())
	switch r.URL.Query().Get("saved") {
	case "1":
		d.Flash = T(pickLang(r), "common.saved_applied")
	case "deleted":
		d.Flash = T(pickLang(r), "common.deleted")
	}
	s.render(w, http.StatusOK, "certs", s.page(r, "certs", d))
}

func (s *Server) certsFail(w http.ResponseWriter, r *http.Request, err error) {
	d := s.certsData(r.Context())
	d.Error = err.Error()
	s.render(w, http.StatusUnprocessableEntity, "certs", s.page(r, "certs", d))
}

// certUpload stores an uploaded certificate (+chain) and its key.
func (s *Server) certUpload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.parseForm(w, r, 2*maxUpload) {
		return
	}
	if !s.cfg.Applier.CanStoreSecrets() {
		s.certsFail(w, r, secret.ErrNoKey)
		return
	}
	certPEM, err1 := readUpload(r, "cert")
	keyPEM, err2 := readUpload(r, "key")
	if err := errors.Join(err1, err2); err != nil {
		s.certsFail(w, r, err)
		return
	}
	if certPEM == nil || keyPEM == nil {
		s.certsFail(w, r, errors.New(T(pickLang(r), "ce.need_both")))
		return
	}
	leaf, _, err := checkPair(certPEM, keyPEM)
	if err != nil {
		s.certsFail(w, r, err)
		return
	}
	if leaf.NotAfter.Before(time.Now()) {
		s.certsFail(w, r, errors.New(T(pickLang(r), "ce.expired")))
		return
	}
	names := certNames(leaf)
	c := model.CustomCert{ID: uuid.NewString()[:8], Name: strings.TrimSpace(r.FormValue("name")),
		Subjects: names, Issuer: leaf.Issuer.CommonName, NotAfter: leaf.NotAfter.UTC()}
	if c.Name == "" {
		c.Name = names[0]
	}
	var blobs []string
	if c.CertBlob, err = s.cfg.Applier.PutBlob(ctx, "cert", c.Name, certPEM); err == nil {
		blobs = append(blobs, c.CertBlob)
		if c.KeyBlob, err = s.cfg.Applier.PutBlob(ctx, "key", c.Name+" key", keyPEM); err == nil {
			blobs = append(blobs, c.KeyBlob)
		}
	}
	if err != nil {
		s.logErr("blob cleanup failed", s.st.DeleteBlobs(ctx, blobs...))
		s.certsFail(w, r, err)
		return
	}
	err = s.changePKI(r, "upload certificate "+c.Name, blobs, func(p *model.PKI) error {
		p.Certs = append(p.Certs, c)
		return nil
	})
	if err != nil {
		s.certsFail(w, r, err)
		return
	}
	s.auditLog(r, "pki.cert.upload", c.Name, strings.Join(names, ", "))
	s.redirect(w, r, "/certs?saved=1")
}

func (s *Server) certDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.changePKI(r, "delete certificate "+id, nil, func(p *model.PKI) error {
		for i := range p.Certs {
			if p.Certs[i].ID == id {
				p.Certs = append(p.Certs[:i], p.Certs[i+1:]...)
				return nil
			}
		}
		return errors.New(T(pickLang(r), "err.not_found"))
	})
	if err != nil {
		s.certsFail(w, r, err)
		return
	}
	s.auditLog(r, "pki.cert.delete", id, "")
	s.redirect(w, r, "/certs?saved=deleted")
}

func (s *Server) certWarnSave(w http.ResponseWriter, r *http.Request) {
	days, err := strconv.Atoi(strings.TrimSpace(r.FormValue("warn_days")))
	if err != nil || days < 1 || days > 365 {
		s.certsFail(w, r, errors.New("1–365"))
		return
	}
	if err := s.changePKI(r, "certificate expiry warning", nil, func(p *model.PKI) error { p.CertWarnDays = days; return nil }); err != nil {
		s.certsFail(w, r, err)
		return
	}
	s.redirect(w, r, "/certs?saved=1")
}

func (s *Server) wildcardAdd(w http.ResponseWriter, r *http.Request) {
	ch := parseTLSChoice(r, "w_")
	wc := model.Wildcard{Domain: strings.ToLower(strings.TrimPrefix(strings.TrimSpace(r.FormValue("domain")), "*.")),
		Mode: ch.Mode, CAID: ch.CAID, Issuer: ch.Issuer}
	err := s.changePKI(r, "add wildcard *."+wc.Domain, nil, func(p *model.PKI) error {
		p.Wildcards = append(p.Wildcards, wc)
		return nil
	})
	if err != nil {
		s.certsFail(w, r, err)
		return
	}
	s.auditLog(r, "pki.wildcard.add", "*."+wc.Domain, string(wc.Mode))
	s.redirect(w, r, "/certs?saved=1")
}

func (s *Server) wildcardDelete(w http.ResponseWriter, r *http.Request) {
	dom := r.PathValue("domain")
	err := s.changePKI(r, "delete wildcard *."+dom, nil, func(p *model.PKI) error {
		for i := range p.Wildcards {
			if p.Wildcards[i].Domain == dom {
				p.Wildcards = append(p.Wildcards[:i], p.Wildcards[i+1:]...)
				return nil
			}
		}
		return errors.New(T(pickLang(r), "err.not_found"))
	})
	if err != nil {
		s.certsFail(w, r, err)
		return
	}
	s.auditLog(r, "pki.wildcard.delete", "*."+dom, "")
	s.redirect(w, r, "/certs?saved=deleted")
}
