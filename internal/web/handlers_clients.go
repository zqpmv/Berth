package web

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"html/template"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zqpmv/Berth/internal/clientpki"
	"github.com/zqpmv/Berth/internal/model"
	"github.com/zqpmv/Berth/internal/store"
)

// Client certificates for mutual TLS. The panel keeps an authority of its
// own for them (never one of Caddy's site CAs), hands the private key of an
// issued certificate out once and keeps only the certificate. Sites that
// accept "certificates issued by the panel" trust that authority and, through
// Caddy's leaf verifier, only the certificates that are not revoked.

type clientCertView struct {
	store.ClientCert
	Status string // ok | revoked | expired
}

type issuedView struct {
	Name, Password string
	P12, PEM       template.URL // data: URLs of the downloads
	File           string
}

type clientsData struct {
	Certs      []clientCertView
	CA         *RootInfo
	UsedBy     []string // sites that accept these certificates
	Issued     *issuedView
	Error      string
	Saved      bool
	CanSecrets bool
	Days       int
	Name       string
}

func (s *Server) clientsData(ctx context.Context) clientsData {
	d := clientsData{CanSecrets: s.cfg.Applier.CanStoreSecrets(), Days: clientpki.DefaultDays}
	certs, _ := s.st.ClientCerts(ctx)
	now := time.Now()
	for _, c := range certs {
		v := clientCertView{ClientCert: c, Status: "ok"}
		switch {
		case c.RevokedAt != nil:
			v.Status = "revoked"
		case !now.Before(c.NotAfter):
			v.Status = "expired"
		}
		d.Certs = append(d.Certs, v)
	}
	if ca, err := s.st.ClientCA(ctx); err == nil && ca.CertPEM != "" {
		if c, err := clientpki.ParseCert(ca.CertPEM); err == nil {
			d.CA = &RootInfo{PEM: ca.CertPEM, DER: c.Raw, Fingerprint: fingerprint(c.Raw), NotAfter: c.NotAfter, Subject: c.Subject.CommonName}
		}
	}
	sites, _ := s.st.Sites(ctx)
	for _, st := range sites {
		if st.Opts.TLS.PanelClients {
			d.UsedBy = append(d.UsedBy, st.Name)
		}
	}
	return d
}

func (s *Server) clientsPage(w http.ResponseWriter, r *http.Request) {
	d := s.clientsData(r.Context())
	d.Saved = r.URL.Query().Get("saved") == "1"
	s.render(w, http.StatusOK, "client_certs", s.page(r, "clients", d))
}

// clientsFail shows the page with an error; name refills the issue form.
func (s *Server) clientsFail(w http.ResponseWriter, r *http.Request, err error, name string) {
	d := s.clientsData(r.Context())
	d.Error = err.Error()
	d.Name = name
	s.render(w, http.StatusUnprocessableEntity, "client_certs", s.page(r, "clients", d))
}

// p12Password is typed by hand on phones, so it is short groups of
// unambiguous characters: 16 of 31 symbols, about 79 bits.
func p12Password() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	var b strings.Builder
	for i := 0; i < 16; i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		b.WriteByte(alphabet[k.Int64()])
	}
	return b.String(), nil
}

// usesPanelClients reports whether Caddy's config depends on the list of
// client certificates.
func usesPanelClients(sites []model.Site) bool {
	for _, st := range sites {
		if st.Opts.TLS.PanelClients {
			return true
		}
	}
	return false
}

// changeClients saves a change of the certificate list. When a site accepts
// these certificates, Caddy gets the new list first and the change is saved
// only if Caddy took it.
func (s *Server) changeClients(r *http.Request, comment string, mutate func(*model.ClientTrust), persist func(context.Context) error) error {
	ctx := r.Context()
	sites, err := s.st.Sites(ctx)
	if err != nil {
		return err
	}
	if !usesPanelClients(sites) {
		return persist(ctx)
	}
	_, err = s.cfg.Applier.Change(ctx, s.actor(r), comment, func(d *model.Desired) error {
		mutate(&d.Clients)
		return nil
	}, persist)
	return err
}

func (s *Server) clientIssue(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.cfg.Applier.CanStoreSecrets() {
		s.clientsFail(w, r, errors.New(T(pickLang(r), "cl.no_key")), "")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	days, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("days")))
	now := time.Now()

	ca, err := s.st.ClientCA(ctx)
	if err != nil {
		s.clientsFail(w, r, err, name)
		return
	}
	var caKey []byte
	newCA := ca.CertPEM == ""
	if newCA {
		if ca.CertPEM, caKey, err = clientpki.NewCA(now); err == nil {
			ca.KeySealed, err = s.cfg.Applier.Seal(caKey)
		}
	} else {
		caKey, err = s.cfg.Applier.Open(ca.KeySealed)
	}
	if err != nil {
		s.clientsFail(w, r, err, name)
		return
	}
	is, err := clientpki.Issue(ca.CertPEM, caKey, name, days, now)
	if err != nil {
		s.clientsFail(w, r, err, name)
		return
	}
	pw, err := p12Password()
	if err != nil {
		s.clientsFail(w, r, err, name)
		return
	}
	p12, err := is.P12(pw)
	if err != nil {
		s.clientsFail(w, r, err, name)
		return
	}
	rec := &store.ClientCert{Name: name, Serial: is.Serial, CertPEM: is.CertPEM, NotBefore: is.Cert.NotBefore, NotAfter: is.Cert.NotAfter}
	if u := currentUser(r); u != nil {
		rec.CreatedBy = u.Username
	}
	err = s.changeClients(r, "issue client certificate "+name,
		func(t *model.ClientTrust) {
			t.CACert = ca.CertPEM
			t.Leaves = append(t.Leaves, is.CertPEM)
		},
		func(ctx context.Context) error {
			if newCA {
				if err := s.st.SaveClientCA(ctx, ca); err != nil {
					return err
				}
			}
			return s.st.AddClientCert(ctx, rec)
		})
	if err != nil {
		s.clientsFail(w, r, err, name)
		return
	}
	s.auditLog(r, "pki.client.issue", name, "serial "+is.Serial)
	d := s.clientsData(ctx)
	d.Issued = &issuedView{Name: name, Password: pw, File: fileSafe(name),
		// The panel builds these URLs itself from base64, so they are safe to mark as such.
		P12: template.URL("data:application/x-pkcs12;base64," + base64.StdEncoding.EncodeToString(p12)),                            //nolint:gosec // G203
		PEM: template.URL("data:application/x-pem-file;base64," + base64.StdEncoding.EncodeToString([]byte(is.CertPEM+is.KeyPEM)))} //nolint:gosec // G203
	// The page carries a private key: it must not be cached.
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, http.StatusOK, "client_certs", s.page(r, "clients", d))
}

// fileSafe turns a certificate name into a download file name.
func fileSafe(name string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(name) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
			b.WriteRune(c)
		default:
			b.WriteByte('-')
		}
	}
	if s := strings.Trim(b.String(), "-."); s != "" {
		return s
	}
	return "client"
}

func (s *Server) clientRevoke(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	certs, err := s.st.ClientCerts(ctx)
	if err != nil {
		s.clientsFail(w, r, err, "")
		return
	}
	var cert *store.ClientCert
	for i := range certs {
		if certs[i].ID == id {
			cert = &certs[i]
		}
	}
	if act := r.PathValue("act"); cert == nil || (act != "revoke" && act != "delete") {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	if r.PathValue("act") == "delete" {
		ok, err := s.st.DeleteClientCert(ctx, id)
		if err != nil || !ok {
			if err == nil {
				err = errors.New(T(pickLang(r), "cl.delete_active"))
			}
			s.clientsFail(w, r, err, "")
			return
		}
		s.auditLog(r, "pki.client.delete", cert.Name, "serial "+cert.Serial)
		s.redirect(w, r, "/certs/clients?saved=1")
		return
	}
	err = s.changeClients(r, "revoke client certificate "+cert.Name,
		func(t *model.ClientTrust) {
			kept := t.Leaves[:0:0]
			for _, l := range t.Leaves {
				if l != cert.CertPEM {
					kept = append(kept, l)
				}
			}
			t.Leaves = kept
		},
		func(ctx context.Context) error {
			_, err := s.st.RevokeClientCert(ctx, id)
			return err
		})
	if err != nil {
		s.clientsFail(w, r, err, "")
		return
	}
	s.auditLog(r, "pki.client.revoke", cert.Name, "serial "+cert.Serial)
	s.redirect(w, r, "/certs/clients?saved=1")
}

// clientCAFile serves the client authority's certificate (public).
func (s *Server) clientCAFile(w http.ResponseWriter, r *http.Request) {
	ca, err := s.st.ClientCA(r.Context())
	if err != nil || ca.CertPEM == "" {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="berth-client-ca.pem"`)
	_, _ = w.Write([]byte(ca.CertPEM))
}
