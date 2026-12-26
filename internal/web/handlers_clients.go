package web

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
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
	Status string // ok | soon | revoked | expired
}

type issuedView struct {
	Name, Password string
	P12, P12Legacy template.URL // data: URLs of the downloads
	PEM            template.URL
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
	CASoon     bool // the authority expires within a year
	OldCAs     int  // replaced authorities that are still trusted
	Soon       int  // valid certificates that expire within WarnDays
	WarnDays   int
	Name       string
}

func (s *Server) clientsData(ctx context.Context) clientsData {
	d := clientsData{CanSecrets: s.cfg.Applier.CanStoreSecrets(), Days: clientpki.DefaultDays}
	certs, _ := s.st.ClientCerts(ctx)
	now := time.Now()
	d.WarnDays = s.certWarnDays(ctx)
	for _, c := range certs {
		v := clientCertView{ClientCert: c, Status: "ok"}
		switch {
		case c.RevokedAt != nil:
			v.Status = "revoked"
		case !now.Before(c.NotAfter):
			v.Status = "expired"
		case expiresSoon(c, now, d.WarnDays):
			v.Status = "soon"
			d.Soon++
		}
		d.Certs = append(d.Certs, v)
	}
	if ca, err := s.st.ClientCA(ctx); err == nil && ca.CertPEM != "" {
		if c, err := clientpki.ParseCert(ca.CertPEM); err == nil {
			d.CASoon = time.Until(c.NotAfter) < 365*24*time.Hour
			d.OldCAs = len(ca.Previous)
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

// certWarnDays is how long before the expiry of a certificate the panel
// starts warning: the setting of the Certificates page.
func (s *Server) certWarnDays(ctx context.Context) int {
	if p, err := s.st.PKI(ctx); err == nil && p.CertWarnDays > 0 {
		return p.CertWarnDays
	}
	return 14
}

// expiresSoon reports whether a certificate that still works expires within
// days.
func expiresSoon(c store.ClientCert, now time.Time, days int) bool {
	return c.Active(now) && c.NotAfter.Before(now.Add(time.Duration(days)*24*time.Hour))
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

// clientBundle is a freshly issued certificate with everything that is
// handed out once: the key, the password and the files.
type clientBundle struct {
	Rec       *store.ClientCert
	KeyPEM    string
	Password  string
	P12       []byte // AES-256, the format OpenSSL 3 writes
	P12Legacy []byte // 3DES and SHA-1, for systems that cannot read the modern one
}

var errNoSecretKey = errors.New("the panel's encryption key (PANEL_SECRET_KEY_FILE) is required")

// clientAuthority returns the client CA with its key, creating one (not yet
// saved: fresh is true) when there is none.
func (s *Server) clientAuthority(ctx context.Context, now time.Time) (ca store.ClientCA, key []byte, fresh bool, err error) {
	if !s.cfg.Applier.CanStoreSecrets() {
		return ca, nil, false, errNoSecretKey
	}
	if ca, err = s.st.ClientCA(ctx); err != nil {
		return ca, nil, false, err
	}
	if ca.CertPEM != "" {
		key, err = s.cfg.Applier.Open(ca.KeySealed)
		return ca, key, false, err
	}
	if ca.CertPEM, key, err = clientpki.NewCA(now); err == nil {
		ca.KeySealed, err = s.cfg.Applier.Seal(key)
	}
	return ca, key, true, err
}

// issueClient issues a certificate and records it; the web page and the API
// share it. With replace the new certificate takes the place of that one,
// which is revoked in the same change.
func (s *Server) issueClient(r *http.Request, name string, days int, replace *store.ClientCert) (*clientBundle, error) {
	ctx := r.Context()
	now := time.Now()
	ca, caKey, newCA, err := s.clientAuthority(ctx, now)
	if err != nil {
		return nil, err
	}
	is, err := clientpki.Issue(ca.CertPEM, caKey, name, days, now)
	if err != nil {
		return nil, err
	}
	b := &clientBundle{KeyPEM: is.KeyPEM}
	if b.Password, err = p12Password(); err != nil {
		return nil, err
	}
	if b.P12, err = is.P12(b.Password); err != nil {
		return nil, err
	}
	if b.P12Legacy, err = is.P12Legacy(b.Password); err != nil {
		return nil, err
	}
	b.Rec = &store.ClientCert{Name: name, Serial: is.Serial, CertPEM: is.CertPEM, NotBefore: is.Cert.NotBefore, NotAfter: is.Cert.NotAfter}
	if a := s.actor(r); a.Username != "" {
		b.Rec.CreatedBy = a.Username
	}
	comment, action, detail := "issue client certificate "+name, "pki.client.issue", "serial "+is.Serial
	if replace != nil {
		comment, action, detail = "reissue client certificate "+name, "pki.client.reissue", "serial "+is.Serial+" replaces "+replace.Serial
	}
	err = s.changeClients(r, comment,
		func(t *model.ClientTrust) {
			t.CACert = ca.CertPEM
			leaves := t.Leaves[:0:0]
			for _, l := range t.Leaves {
				if replace == nil || l != replace.CertPEM {
					leaves = append(leaves, l)
				}
			}
			t.Leaves = append(leaves, is.CertPEM)
		},
		func(ctx context.Context) error {
			if newCA {
				if err := s.st.SaveClientCA(ctx, ca); err != nil {
					return err
				}
			}
			if err := s.st.AddClientCert(ctx, b.Rec); err != nil {
				return err
			}
			if replace != nil {
				_, err := s.st.RevokeClientCert(ctx, replace.ID)
				return err
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	s.auditLog(r, action, name, detail)
	return b, nil
}

var errClientRevoked = errors.New("a revoked certificate is not reissued; issue a new one")

// reissueClient issues a certificate with the name and the term of cert and
// revokes cert. A revoked certificate is not reissued: whoever revoked it
// meant its holder to lose access.
func (s *Server) reissueClient(r *http.Request, cert *store.ClientCert) (*clientBundle, error) {
	if cert.RevokedAt != nil {
		return nil, errClientRevoked
	}
	days := int(cert.NotAfter.Sub(cert.NotBefore).Hours()/24 + 0.5)
	days = min(max(days, 1), 3650)
	return s.issueClient(r, cert.Name, days, cert)
}

// clientCert finds an issued certificate by ID; nil when there is none.
func (s *Server) clientCert(ctx context.Context, id int64) (*store.ClientCert, error) {
	certs, err := s.st.ClientCerts(ctx)
	if err != nil {
		return nil, err
	}
	for i := range certs {
		if certs[i].ID == id {
			return &certs[i], nil
		}
	}
	return nil, nil
}

// revokeClient revokes a certificate: Caddy stops accepting it first, then
// the revocation is recorded.
func (s *Server) revokeClient(r *http.Request, cert *store.ClientCert) error {
	err := s.changeClients(r, "revoke client certificate "+cert.Name,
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
			_, err := s.st.RevokeClientCert(ctx, cert.ID)
			return err
		})
	if err == nil {
		s.auditLog(r, "pki.client.revoke", cert.Name, "serial "+cert.Serial)
	}
	return err
}

var errClientStillValid = errors.New("revoke a valid certificate before removing it")

// deleteClient removes a revoked or expired certificate from the list.
func (s *Server) deleteClient(r *http.Request, cert *store.ClientCert) error {
	ok, err := s.st.DeleteClientCert(r.Context(), cert.ID)
	if err != nil {
		return err
	}
	if !ok {
		return errClientStillValid
	}
	s.auditLog(r, "pki.client.delete", cert.Name, "serial "+cert.Serial)
	return nil
}

// rotateClientCA replaces the client authority. Without keep every
// certificate of the old one stops working: that is the point when its key
// may have leaked. With keep the issued certificates stay accepted until
// they expire or are revoked, and the old authority stays trusted for them.
func (s *Server) rotateClientCA(r *http.Request, keep bool) (revoked int64, err error) {
	if !s.cfg.Applier.CanStoreSecrets() {
		return 0, errNoSecretKey
	}
	now := time.Now()
	var ca store.ClientCA
	var key []byte
	if ca.CertPEM, key, err = clientpki.NewCA(now); err != nil {
		return 0, err
	}
	if ca.KeySealed, err = s.cfg.Applier.Seal(key); err != nil {
		return 0, err
	}
	var leaves []string
	if keep {
		old, err := s.st.ClientCA(r.Context())
		if err != nil {
			return 0, err
		}
		certs, err := s.st.ClientCerts(r.Context())
		if err != nil {
			return 0, err
		}
		for _, c := range certs {
			if c.Active(now) {
				leaves = append(leaves, c.CertPEM)
			}
		}
		ca.Previous = clientpki.LiveAuthorities(append(old.Previous, old.CertPEM), leaves, now)
	}
	err = s.changeClients(r, "replace the client certificate authority",
		func(t *model.ClientTrust) {
			*t = model.ClientTrust{CACert: ca.CertPEM, OldCAs: ca.Previous, Leaves: leaves}
		},
		func(ctx context.Context) error {
			if err := s.st.SaveClientCA(ctx, ca); err != nil {
				return err
			}
			if keep {
				return nil
			}
			revoked, err = s.st.RevokeAllClientCerts(ctx)
			return err
		})
	if err == nil {
		detail := fmt.Sprintf("%d certificates revoked", revoked)
		if keep {
			detail = fmt.Sprintf("%d issued certificates kept", len(leaves))
		}
		s.auditLog(r, "pki.client.ca_rotate", "client CA", detail)
	}
	return revoked, err
}

func (s *Server) clientIssue(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("name"))
	days, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("days")))
	b, err := s.issueClient(r, name, days, nil)
	if err != nil {
		if errors.Is(err, errNoSecretKey) {
			err = errors.New(T(pickLang(r), "cl.no_key"))
		}
		s.clientsFail(w, r, err, name)
		return
	}
	s.showIssued(w, r, name, b)
}

// showIssued renders the page with the downloads of a certificate that has
// just been issued.
func (s *Server) showIssued(w http.ResponseWriter, r *http.Request, name string, b *clientBundle) {
	// The panel builds these URLs itself from base64, so they are safe to mark as such.
	data := func(mime string, raw []byte) template.URL {
		return template.URL("data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw)) //nolint:gosec // G203
	}
	d := s.clientsData(r.Context())
	d.Issued = &issuedView{Name: name, Password: b.Password, File: fileSafe(name),
		P12: data("application/x-pkcs12", b.P12), P12Legacy: data("application/x-pkcs12", b.P12Legacy),
		PEM: data("application/x-pem-file", []byte(b.Rec.CertPEM+b.KeyPEM))}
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
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	cert, err := s.clientCert(r.Context(), id)
	if err != nil {
		s.clientsFail(w, r, err, "")
		return
	}
	act := r.PathValue("act")
	if cert == nil || (act != "revoke" && act != "delete" && act != "reissue") {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	if act == "reissue" {
		b, err := s.reissueClient(r, cert)
		switch {
		case errors.Is(err, errNoSecretKey):
			err = errors.New(T(pickLang(r), "cl.no_key"))
		case errors.Is(err, errClientRevoked):
			err = errors.New(T(pickLang(r), "cl.reissue_revoked"))
		}
		if err != nil {
			s.clientsFail(w, r, err, "")
			return
		}
		s.showIssued(w, r, cert.Name, b)
		return
	}
	if act == "delete" {
		err = s.deleteClient(r, cert)
		if errors.Is(err, errClientStillValid) {
			err = errors.New(T(pickLang(r), "cl.delete_active"))
		}
	} else {
		err = s.revokeClient(r, cert)
	}
	if err != nil {
		s.clientsFail(w, r, err, "")
		return
	}
	s.redirect(w, r, "/certs/clients?saved=1")
}

// clientCARotate replaces the authority after the word ROTATE is typed.
func (s *Server) clientCARotate(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("confirm") != "ROTATE" {
		s.clientsFail(w, r, errors.New(T(pickLang(r), "cl.rotate_confirm_needed")), "")
		return
	}
	if _, err := s.rotateClientCA(r, r.FormValue("keep") != ""); err != nil {
		if errors.Is(err, errNoSecretKey) {
			err = errors.New(T(pickLang(r), "cl.no_key"))
		}
		s.clientsFail(w, r, err, "")
		return
	}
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
