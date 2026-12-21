package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/model"
)

const (
	dirLE        = "https://acme-v02.api.letsencrypt.org/directory"
	dirLEStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	dirZeroSSL   = "https://acme.zerossl.com/v2/DV90"
)

type issuerRow struct {
	I      model.Issuer
	UsedBy []string
}

type issuersData struct {
	Rows    []issuerRow
	Offline bool
	Flash   string
}

func (s *Server) issuers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st, _ := s.st.Settings(ctx)
	p, _ := s.st.PKI(ctx)
	sites, _ := s.st.Sites(ctx)
	use := usage(sites, st, p)
	d := issuersData{Offline: st.Offline}
	for _, i := range p.Issuers {
		d.Rows = append(d.Rows, issuerRow{I: i, UsedBy: use["issuer:"+i.ID]})
	}
	switch r.URL.Query().Get("saved") {
	case "1":
		d.Flash = T(pickLang(r), "common.saved_applied")
	case "deleted":
		d.Flash = T(pickLang(r), "common.deleted")
	}
	s.render(w, http.StatusOK, "issuers", s.page(r, "issuers", d))
}

type issuerForm struct {
	I            model.Issuer
	New          bool
	Error        string
	HasRoot      bool
	HasEAB       bool
	HasCreds     bool
	Providers    []string // dns.providers.* compiled into Caddy
	ProvidersKnw bool     // module list is known
	CAs          []model.CA
	Offline      bool
	CanSecrets   bool
	Check        *checkResult
	ResolversTxt string
	PreferredTxt string
}

func (s *Server) issuerFormData(ctx context.Context, i model.Issuer, isNew bool) issuerForm {
	st, _ := s.st.Settings(ctx)
	p, _ := s.st.PKI(ctx)
	f := issuerForm{I: i, New: isNew, HasRoot: i.RootCert != "", HasEAB: i.EABMacKey != "", HasCreds: i.DNSCredentials != "",
		CAs: p.CAs, Offline: st.Offline, CanSecrets: s.cfg.Applier.CanStoreSecrets(),
		ResolversTxt: strings.Join(i.DNSResolvers, " "), PreferredTxt: strings.Join(i.PreferredRootCN, "\n")}
	mods := s.cfg.Applier.Status().Modules
	f.ProvidersKnw = len(mods) > 0
	for _, m := range mods {
		if name, ok := strings.CutPrefix(m, "dns.providers."); ok {
			f.Providers = append(f.Providers, name)
		}
	}
	sort.Strings(f.Providers)
	return f
}

func issuerPreset(name string, p model.PKI) model.Issuer {
	switch name {
	case "le":
		return model.Issuer{ID: "letsencrypt", Name: "Let's Encrypt", Public: true, Directory: dirLE}
	case "le-staging":
		return model.Issuer{ID: "le-staging", Name: "Let's Encrypt (staging)", Public: true, Directory: dirLEStaging}
	case "zerossl":
		return model.Issuer{ID: "zerossl", Name: "ZeroSSL", Public: true, Directory: dirZeroSSL}
	case "caddy":
		dir := "https://acme.home.lan/acme/local/directory"
		if p.ACMEServer.Host != "" {
			dir = p.ACMEServer.DirectoryURL()
		}
		return model.Issuer{ID: "caddy-acme", Name: "Caddy ACME server", Directory: dir}
	default:
		return model.Issuer{ID: "stepca", Name: "step-ca", Directory: "https://ca.home.lan:9000/acme/acme/directory"}
	}
}

func (s *Server) issuerNew(w http.ResponseWriter, r *http.Request) {
	p, _ := s.st.PKI(r.Context())
	i := issuerPreset(r.URL.Query().Get("preset"), p)
	for n := 2; p.Issuer(i.ID) != nil; n++ {
		i.ID = fmt.Sprintf("%s-%d", strings.TrimRight(i.ID, "-0123456789"), n)
	}
	s.render(w, http.StatusOK, "issuer", s.page(r, "issuers", s.issuerFormData(r.Context(), i, true)))
}

func (s *Server) issuerEdit(w http.ResponseWriter, r *http.Request) {
	p, _ := s.st.PKI(r.Context())
	i := p.Issuer(r.PathValue("id"))
	if i == nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	s.render(w, http.StatusOK, "issuer", s.page(r, "issuers", s.issuerFormData(r.Context(), *i, false)))
}

// parseCredentials turns "key=value" lines into a JSON object.
func parseCredentials(text string) (string, error) {
	m := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return "", fmt.Errorf("credentials: expected key=value, got %q", line)
		}
		if k == "name" {
			return "", errors.New("credentials: \"name\" is reserved for the provider")
		}
		m[k] = v
	}
	if len(m) == 0 {
		return "", nil
	}
	b, _ := json.Marshal(m)
	return string(b), nil
}

// parseIssuer reads the form into an issuer; old supplies kept secrets.
func (s *Server) parseIssuer(r *http.Request, old *model.Issuer) model.Issuer {
	i := model.Issuer{
		ID:              strings.ToLower(strings.TrimSpace(r.FormValue("id"))),
		Name:            strings.TrimSpace(r.FormValue("name")),
		Public:          r.FormValue("public") == "on",
		Directory:       strings.TrimSpace(r.FormValue("directory")),
		Email:           strings.TrimSpace(r.FormValue("email")),
		EABKeyID:        strings.TrimSpace(r.FormValue("eab_key_id")),
		Challenge:       r.FormValue("challenge"),
		DNSProvider:     strings.TrimSpace(r.FormValue("dns_provider")),
		DNSResolvers:    splitList(r.FormValue("dns_resolvers")),
		PreferredRootCN: nonEmptyLines(r.FormValue("preferred_root_cn")),
		KeyType:         r.FormValue("key_type"),
	}
	if i.Name == "" {
		i.Name = i.ID
	}
	if i.Challenge != model.ChallengeDNS {
		i.DNSProvider, i.DNSResolvers = "", nil
	}
	if old != nil {
		i.RootCert, i.EABMacKey, i.DNSCredentials = old.RootCert, old.EABMacKey, old.DNSCredentials
		if i.EABKeyID == "" {
			i.EABMacKey = ""
		}
		if i.Challenge != model.ChallengeDNS {
			i.DNSCredentials = ""
		}
	}
	if r.FormValue("drop_root") == "on" {
		i.RootCert = ""
	}
	return i
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (s *Server) issuerSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	lang := pickLang(r)
	if !s.parseForm(w, r, 2*maxUpload) {
		return
	}
	isNew := r.FormValue("new") == "1"
	p, _ := s.st.PKI(ctx)
	old := p.Issuer(strings.ToLower(strings.TrimSpace(r.FormValue("id"))))
	if !isNew && old == nil {
		s.fail(w, r, http.StatusNotFound, T(lang, "err.not_found"))
		return
	}
	if isNew {
		old = nil
	}
	i := s.parseIssuer(r, old)
	f := s.issuerFormData(ctx, i, isNew)
	fail := func(err error) {
		f.Error = err.Error()
		s.render(w, http.StatusUnprocessableEntity, "issuer", s.page(r, "issuers", f))
	}
	if isNew && p.Issuer(i.ID) != nil {
		fail(fmt.Errorf(T(lang, "is.exists"), i.ID))
		return
	}
	st, _ := s.st.Settings(ctx)
	if st.Offline && i.Public {
		fail(errors.New(T(lang, "is.offline_public")))
		return
	}
	var newBlobs []string
	cleanup := func() { s.logErr("blob cleanup failed", s.st.DeleteBlobs(ctx, newBlobs...)) }
	put := func(kind, name string, b []byte) (string, error) {
		id, err := s.cfg.Applier.PutBlob(ctx, kind, name, b)
		if err == nil {
			newBlobs = append(newBlobs, id)
		}
		return id, err
	}

	// Trusted root: uploaded file or the root of one of our CAs.
	rootPEM, err := readUpload(r, "root_file")
	if err != nil {
		fail(err)
		return
	}
	if caID := r.FormValue("root_ca"); rootPEM == nil && caID != "" {
		ri, err := s.rootInfo(ctx, caID)
		if err != nil {
			fail(err)
			return
		}
		rootPEM = []byte(ri.PEM)
	}
	if rootPEM != nil {
		if _, err := parseCerts(rootPEM); err != nil {
			fail(fmt.Errorf("root: %w", err))
			return
		}
		if i.RootCert, err = put("cert", i.ID+" trusted root", rootPEM); err != nil {
			fail(err)
			return
		}
	}
	if mac := strings.TrimSpace(r.FormValue("eab_mac_key")); mac != "" && i.EABKeyID != "" {
		if i.EABMacKey, err = put("secret", i.ID+" EAB MAC key", []byte(mac)); err != nil {
			cleanup()
			fail(err)
			return
		}
	}
	if creds := r.FormValue("dns_credentials"); strings.TrimSpace(creds) != "" && i.Challenge == model.ChallengeDNS {
		js, err := parseCredentials(creds)
		if err == nil && js != "" {
			i.DNSCredentials, err = put("secret", i.ID+" DNS credentials", []byte(js))
		}
		if err != nil {
			cleanup()
			fail(err)
			return
		}
	}
	if i.Challenge == model.ChallengeDNS && f.ProvidersKnw && !contains(f.Providers, i.DNSProvider) {
		cleanup()
		fail(fmt.Errorf(T(lang, "is.no_provider"), i.DNSProvider))
		return
	}
	if err := i.Validate(); err != nil {
		cleanup()
		fail(err)
		return
	}
	comment := "update certificate source " + i.ID
	if isNew {
		comment = "add certificate source " + i.ID
	}
	err = s.changePKI(r, comment, newBlobs, func(p *model.PKI) error {
		if x := p.Issuer(i.ID); x != nil {
			*x = i
		} else {
			p.Issuers = append(p.Issuers, i)
		}
		return nil
	})
	if err != nil {
		f.I = i
		fail(err)
		return
	}
	s.auditLog(r, "pki.issuer.save", i.ID, i.Directory)
	s.redirect(w, r, "/issuers?saved=1")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (s *Server) issuerDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.changePKI(r, "delete certificate source "+id, nil, func(p *model.PKI) error {
		for i := range p.Issuers {
			if p.Issuers[i].ID == id {
				p.Issuers = append(p.Issuers[:i], p.Issuers[i+1:]...)
				return nil
			}
		}
		return errors.New(T(pickLang(r), "err.not_found"))
	})
	if err != nil {
		s.fail(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.auditLog(r, "pki.issuer.delete", id, "")
	s.redirect(w, r, "/issuers?saved=deleted")
}

// ---------- directory check ----------

type checkResult struct {
	URL       string
	Reachable bool
	Trusted   bool
	Valid     bool
	EAB       bool
	Terms     string
	Error     string
}

// checkACMEDirectory fetches an ACME directory. With rootPEM set, only that
// root is trusted (this is what Caddy will do with trusted_roots).
func checkACMEDirectory(ctx context.Context, dir string, rootPEM []byte) checkResult {
	res := checkResult{URL: dir}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if rootPEM != nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(rootPEM) {
			res.Error = "invalid root PEM"
			return res
		}
		tc.RootCAs = pool
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dir, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	resp, err := client.Do(req)
	if err != nil {
		var uae x509.UnknownAuthorityError
		var cie x509.CertificateInvalidError
		var hne x509.HostnameError
		if errors.As(err, &uae) || errors.As(err, &cie) || errors.As(err, &hne) {
			res.Reachable = true
		}
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	res.Reachable, res.Trusted = true, true
	var d struct {
		NewNonce   string `json:"newNonce"`
		NewAccount string `json:"newAccount"`
		NewOrder   string `json:"newOrder"`
		Meta       struct {
			TermsOfService          string `json:"termsOfService"`
			ExternalAccountRequired bool   `json:"externalAccountRequired"`
		} `json:"meta"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &d) != nil || d.NewNonce == "" || d.NewAccount == "" || d.NewOrder == "" {
		res.Error = fmt.Sprintf("HTTP %d: not an ACME directory", resp.StatusCode)
		return res
	}
	res.Valid, res.EAB, res.Terms = true, d.Meta.ExternalAccountRequired, d.Meta.TermsOfService
	return res
}

// issuerCheck tests the directory from the (unsaved) form.
func (s *Server) issuerCheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	lang := pickLang(r)
	if !s.parseForm(w, r, 2*maxUpload) {
		return
	}
	st, _ := s.st.Settings(ctx)
	p, _ := s.st.PKI(ctx)
	old := p.Issuer(strings.TrimSpace(r.FormValue("id")))
	if r.FormValue("new") == "1" {
		old = nil
	}
	i := s.parseIssuer(r, old)
	res := &checkResult{URL: i.Directory}
	if st.Offline && i.Public {
		res.Error = T(lang, "is.offline_public")
	} else if !strings.HasPrefix(i.Directory, "https://") {
		res.Error = "directory must be an https:// URL"
	} else {
		rootPEM, err := readUpload(r, "root_file")
		if err == nil && rootPEM == nil {
			if caID := r.FormValue("root_ca"); caID != "" {
				if ri, err2 := s.rootInfo(ctx, caID); err2 == nil {
					rootPEM = []byte(ri.PEM)
				}
			} else if i.RootCert != "" {
				rootPEM, err = s.cfg.Applier.BlobData(ctx, i.RootCert)
			}
		}
		if err != nil {
			res.Error = err.Error()
		} else {
			cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			x := checkACMEDirectory(cctx, i.Directory, rootPEM)
			res = &x
		}
	}
	s.auditLog(r, "pki.issuer.check", i.Directory, fmt.Sprintf("valid=%v", res.Valid))
	s.render(w, http.StatusOK, "issuer#check", s.page(r, "issuers", res))
}
