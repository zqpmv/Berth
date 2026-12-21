package web

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/caddyapi"
	"github.com/caddy-panel/caddy-panel/internal/model"
	"github.com/caddy-panel/caddy-panel/internal/secret"
)

// RootInfo describes a CA root certificate as served by Caddy.
type RootInfo struct {
	CA          *caddyapi.CA
	PEM         string
	DER         []byte
	Fingerprint string
	NotAfter    time.Time
	Subject     string
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	fp := make([]string, len(sum))
	for i, b := range sum {
		fp[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(fp, ":")
}

func (s *Server) rootInfo(ctx context.Context, caID string) (*RootInfo, error) {
	ca, err := s.cfg.Caddy.PKICA(ctx, caID)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode([]byte(ca.RootCertificate))
	if blk == nil {
		return nil, errors.New("CA returned no root certificate")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	return &RootInfo{CA: ca, PEM: ca.RootCertificate, DER: blk.Bytes, Fingerprint: fingerprint(blk.Bytes),
		NotAfter: cert.NotAfter, Subject: cert.Subject.CommonName}, nil
}

// ---------- CA list ----------

type caView struct {
	CA       model.CA
	Root     *RootInfo
	Err      string
	Imported bool
	UsedBy   []string
}

type pkiData struct {
	CAs        []caView
	Root       *RootInfo // local CA, for install instructions
	Err        string
	PublicURL  string
	PublicOn   bool
	ACME       model.ACMEServer
	ACMEDir    string
	ACMERoot   string // download path of the ACME server's CA root
	Challenges map[string]bool
	Flash      string
	Error      string
}

// usage lists what references each CA / issuer / certificate.
func usage(sites []model.Site, st model.Settings, p model.PKI) map[string][]string {
	u := map[string][]string{}
	add := func(k, who string) { u[k] = append(u[k], who) }
	for _, x := range sites {
		switch x.TLSMode {
		case model.TLSInternal:
			ca := x.CAID
			if ca == "" {
				ca = model.LocalCAID
			}
			add("ca:"+ca, x.Name)
		case model.TLSLocalACME, model.TLSPublicACME:
			if x.IssuerID != "" {
				add("issuer:"+x.IssuerID, x.Name)
			}
		case model.TLSCustom:
			add("cert:"+x.CertID, x.Name)
		}
	}
	if st.DefaultTLS == model.TLSInternal && st.DefaultCA != "" {
		add("ca:"+st.DefaultCA, "default")
	}
	if st.DefaultIssuer != "" {
		add("issuer:"+st.DefaultIssuer, "default")
	}
	if p.ACMEServer.Enabled {
		ca := p.ACMEServer.CAID
		if ca == "" {
			ca = model.LocalCAID
		}
		add("ca:"+ca, "acme_server")
	}
	for _, w := range p.Wildcards {
		if w.CAID != "" {
			add("ca:"+w.CAID, "*."+w.Domain)
		}
		if w.Issuer != "" {
			add("issuer:"+w.Issuer, "*."+w.Domain)
		}
	}
	return u
}

func (s *Server) pkiData(ctx context.Context) pkiData {
	st, _ := s.st.Settings(ctx)
	p, _ := s.st.PKI(ctx)
	sites, _ := s.st.Sites(ctx)
	use := usage(sites, st, p)
	d := pkiData{PublicOn: st.RootPublishing && st.RootHost != "", ACME: p.ACMEServer, Challenges: map[string]bool{}}
	if d.PublicOn {
		d.PublicURL = "http://" + st.RootHost + "/"
	}
	for _, ca := range p.CAs {
		v := caView{CA: ca, Imported: ca.RootCert != "", UsedBy: use["ca:"+ca.ID]}
		root, err := s.rootInfo(ctx, ca.ID)
		if err != nil {
			v.Err = err.Error()
		}
		v.Root = root
		if ca.ID == model.LocalCAID {
			d.Root, d.Err = root, v.Err
		}
		d.CAs = append(d.CAs, v)
	}
	if d.ACME.Host == "" && len(st.RootHost) > 0 {
		if i := strings.Index(st.RootHost, "."); i > 0 {
			d.ACME.Host = "acme" + st.RootHost[i:]
		}
	}
	if d.ACME.Enabled {
		d.ACMEDir = d.ACME.DirectoryURL()
		if st.HTTPSPort != 0 && st.HTTPSPort != 443 {
			d.ACMEDir = strings.Replace(d.ACMEDir, d.ACME.Host+"/", d.ACME.Host+":"+strconv.Itoa(st.HTTPSPort)+"/", 1)
		}
		ca := d.ACME.CAID
		if ca == "" {
			ca = model.LocalCAID
		}
		d.ACMERoot = "/pki/ca/" + ca + "/root.crt"
	}
	for _, c := range d.ACME.Challenges {
		d.Challenges[c] = true
	}
	return d
}

func (s *Server) pki(w http.ResponseWriter, r *http.Request) {
	d := s.pkiData(r.Context())
	switch r.URL.Query().Get("saved") {
	case "1":
		d.Flash = T(pickLang(r), "common.saved_applied")
	case "deleted":
		d.Flash = T(pickLang(r), "common.deleted")
	}
	s.render(w, http.StatusOK, "pki", s.page(r, "pki", d))
}

// ---------- root downloads ----------

func (s *Server) pkiFile(w http.ResponseWriter, r *http.Request) {
	s.serveRoot(w, r, model.LocalCAID, r.PathValue("file"))
}

func (s *Server) pkiCAFile(w http.ResponseWriter, r *http.Request) {
	s.serveRoot(w, r, r.PathValue("ca"), r.PathValue("file"))
}

func (s *Server) publicCAFile(w http.ResponseWriter, r *http.Request) {
	s.serveRoot(w, r, model.LocalCAID, r.PathValue("file"))
}

func (s *Server) publicCACAFile(w http.ResponseWriter, r *http.Request) {
	s.serveRoot(w, r, r.PathValue("ca"), r.PathValue("file"))
}

func (s *Server) serveRoot(w http.ResponseWriter, r *http.Request, caID, file string) {
	p, _ := s.st.PKI(r.Context())
	if model.ValidID(caID) != nil || p.CA(caID) == nil {
		http.NotFound(w, r)
		return
	}
	root, err := s.rootInfo(r.Context(), caID)
	if err != nil {
		http.Error(w, "CA unavailable", http.StatusServiceUnavailable)
		return
	}
	base := "berth-root"
	if caID != model.LocalCAID {
		base = "berth-" + caID + "-root"
	}
	w.Header().Set("Cache-Control", "no-store")
	switch file {
	case "root.crt", "root.pem":
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.crt"`)
		_, _ = w.Write([]byte(root.PEM))
	case "root.der", "root.cer":
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.cer"`)
		_, _ = w.Write(root.DER)
	case "root.mobileconfig":
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.mobileconfig"`)
		_, _ = w.Write(mobileconfig(root))
	default:
		http.NotFound(w, r)
	}
}

// mobileconfig builds an unsigned iOS/macOS profile with the root cert.
// UUIDs are derived from the fingerprint so re-downloads replace the profile.
func mobileconfig(root *RootInfo) []byte {
	sum := sha256.Sum256(root.DER)
	u1 := uuidFrom(sum[:16])
	u2 := uuidFrom(sum[16:])
	name := html.EscapeString(root.Subject)
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key><string>berth-root.cer</string>
			<key>PayloadContent</key><data>%s</data>
			<key>PayloadDescription</key><string>Adds the local network root certificate</string>
			<key>PayloadDisplayName</key><string>%s</string>
			<key>PayloadIdentifier</key><string>local.berth.root.%s</string>
			<key>PayloadType</key><string>com.apple.security.root</string>
			<key>PayloadUUID</key><string>%s</string>
			<key>PayloadVersion</key><integer>1</integer>
		</dict>
	</array>
	<key>PayloadDisplayName</key><string>%s</string>
	<key>PayloadIdentifier</key><string>local.berth.profile.%s</string>
	<key>PayloadRemovalDisallowed</key><false/>
	<key>PayloadType</key><string>Configuration</string>
	<key>PayloadUUID</key><string>%s</string>
	<key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
`, base64.StdEncoding.EncodeToString(root.DER), name, u1, u1, name, u2, u2))
}

func uuidFrom(b []byte) string {
	x := make([]byte, 16)
	copy(x, b)
	x[6] = (x[6] & 0x0f) | 0x40
	x[8] = (x[8] & 0x3f) | 0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", x[0:4], x[4:6], x[6:8], x[8:10], x[10:16])
}

type publicCAData struct {
	Root   *RootInfo
	Err    string
	Others []caView
}

func (s *Server) publicCA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := publicCAData{}
	root, err := s.rootInfo(ctx, model.LocalCAID)
	if err != nil {
		d.Err = err.Error()
	}
	d.Root = root
	p, _ := s.st.PKI(ctx)
	for _, ca := range p.CAs {
		if ca.ID == model.LocalCAID {
			continue
		}
		if ri, err := s.rootInfo(ctx, ca.ID); err == nil {
			d.Others = append(d.Others, caView{CA: ca, Root: ri})
		}
	}
	s.render(w, http.StatusOK, "public_ca", s.page(r, "", d))
}

// ---------- PKI changes ----------

func clonePKI(p model.PKI) (model.PKI, error) {
	var out model.PKI
	b, err := json.Marshal(p)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	return out, err
}

// changePKI applies mutate to a copy of the PKI, pushes the config and saves
// it. Blobs created for the change (newBlobs) are removed if it fails; blobs
// no longer referenced after a successful change are deleted, unless a
// stored version still refers to them.
func (s *Server) changePKI(r *http.Request, comment string, newBlobs []string, mutate func(p *model.PKI) error) error {
	ctx := r.Context()
	var before, after model.PKI
	_, err := s.cfg.Applier.Change(ctx, s.actor(r), comment,
		func(d *model.Desired) error {
			before = d.PKI
			p, err := clonePKI(d.PKI)
			if err != nil {
				return err
			}
			if err := mutate(&p); err != nil {
				return err
			}
			if err := p.Validate(); err != nil {
				return err
			}
			d.PKI, after = p, p
			return s.cfg.Applier.LoadSecrets(ctx, d)
		},
		func(ctx context.Context) error { return s.st.SavePKI(ctx, after) })
	if err != nil {
		s.logErr("blob cleanup failed", s.st.DeleteBlobs(ctx, newBlobs...))
		return err
	}
	keep := map[string]bool{}
	for _, id := range after.Blobs() {
		keep[id] = true
	}
	var gone []string
	for _, id := range before.Blobs() {
		if !keep[id] {
			gone = append(gone, id)
		}
	}
	// Kept while an older version still uses them, so it can be rolled back to.
	s.logErr("blob cleanup failed", s.st.DeleteUnusedBlobs(ctx, gone...))
	return nil
}

// ---------- CA form ----------

type caFormData struct {
	CA         model.CA
	New        bool
	Error      string
	Imported   bool
	HasInter   bool
	CanSecrets bool
	UsedBy     []string
}

func (s *Server) caNew(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "ca_form", s.page(r, "pki", caFormData{New: true, CanSecrets: s.cfg.Applier.CanStoreSecrets(),
		CA: model.CA{IntermediateLifetime: "7d"}}))
}

func (s *Server) caEdit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := s.st.PKI(ctx)
	ca := p.CA(r.PathValue("ca"))
	if ca == nil {
		s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
		return
	}
	st, _ := s.st.Settings(ctx)
	sites, _ := s.st.Sites(ctx)
	s.render(w, http.StatusOK, "ca_form", s.page(r, "pki", caFormData{CA: *ca, Imported: ca.RootCert != "",
		HasInter: ca.IntermediateCert != "", CanSecrets: s.cfg.Applier.CanStoreSecrets(), UsedBy: usage(sites, st, p)["ca:"+ca.ID]}))
}

func (s *Server) caSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	lang := pickLang(r)
	if !s.parseForm(w, r, 4*maxUpload) {
		return
	}
	f := caFormData{New: r.FormValue("new") == "1", CanSecrets: s.cfg.Applier.CanStoreSecrets()}
	ca := model.CA{
		ID:                   strings.ToLower(strings.TrimSpace(r.FormValue("id"))),
		Name:                 strings.TrimSpace(r.FormValue("name")),
		RootCN:               strings.TrimSpace(r.FormValue("root_cn")),
		IntermediateCN:       strings.TrimSpace(r.FormValue("intermediate_cn")),
		IntermediateLifetime: strings.TrimSpace(r.FormValue("intermediate_lifetime")),
		MaintenanceInterval:  strings.TrimSpace(r.FormValue("maintenance_interval")),
	}
	if v := strings.TrimSpace(r.FormValue("renewal_window_ratio")); v != "" {
		ca.RenewalWindowRatio, _ = strconv.ParseFloat(v, 64)
	}
	f.CA = ca
	fail := func(err error) {
		f.Error = err.Error()
		s.render(w, http.StatusUnprocessableEntity, "ca_form", s.page(r, "pki", f))
	}
	p, _ := s.st.PKI(ctx)
	old := p.CA(ca.ID)
	if f.New && old != nil {
		fail(fmt.Errorf(T(lang, "ca.exists"), ca.ID))
		return
	}
	if !f.New && old == nil {
		s.fail(w, r, http.StatusNotFound, T(lang, "err.not_found"))
		return
	}
	if old != nil {
		ca.RootCert, ca.RootKey, ca.IntermediateCert, ca.IntermediateKey = old.RootCert, old.RootKey, old.IntermediateCert, old.IntermediateKey
		f.Imported, f.HasInter = old.RootCert != "", old.IntermediateCert != ""
	}
	if err := ca.Validate(); err != nil {
		fail(err)
		return
	}
	if r.FormValue("drop_import") == "on" {
		ca.RootCert, ca.RootKey, ca.IntermediateCert, ca.IntermediateKey = "", "", "", ""
	}

	// Imported key pairs.
	rootCert, err1 := readUpload(r, "root_cert")
	rootKey, err2 := readUpload(r, "root_key")
	intCert, err3 := readUpload(r, "int_cert")
	intKey, err4 := readUpload(r, "int_key")
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		fail(err)
		return
	}
	var newBlobs []string
	if rootCert != nil || rootKey != nil || intCert != nil || intKey != nil {
		if !s.cfg.Applier.CanStoreSecrets() {
			fail(secret.ErrNoKey)
			return
		}
		ids, err := s.importCA(ctx, lang, ca.ID, rootCert, rootKey, intCert, intKey, &ca)
		newBlobs = ids
		if err != nil {
			s.logErr("blob cleanup failed", s.st.DeleteBlobs(ctx, ids...))
			fail(err)
			return
		}
	}
	comment := "update CA " + ca.ID
	if f.New {
		comment = "add CA " + ca.ID
	}
	err := s.changePKI(r, comment, newBlobs, func(p *model.PKI) error {
		if c := p.CA(ca.ID); c != nil {
			*c = ca
		} else {
			p.CAs = append(p.CAs, ca)
		}
		return nil
	})
	if err != nil {
		fail(err)
		return
	}
	s.auditLog(r, "pki.ca.save", ca.ID, "")
	s.redirect(w, r, "/pki?saved=1")
}

// importCA validates and stores uploaded CA material into ca.
func (s *Server) importCA(ctx context.Context, lang, id string, rootCert, rootKey, intCert, intKey []byte, ca *model.CA) ([]string, error) {
	var ids []string
	put := func(kind, name string, b []byte) (string, error) {
		bid, err := s.cfg.Applier.PutBlob(ctx, kind, name, b)
		if err == nil {
			ids = append(ids, bid)
		}
		return bid, err
	}
	if (rootCert == nil) != (rootKey == nil) {
		return nil, errors.New(T(lang, "ca.need_pair"))
	}
	if (intCert == nil) != (intKey == nil) {
		return nil, errors.New(T(lang, "ca.need_pair"))
	}
	var root *x509.Certificate
	if rootCert != nil {
		c, _, err := checkPair(rootCert, rootKey)
		if err != nil {
			return nil, fmt.Errorf("root: %w", err)
		}
		if !c.IsCA || c.CheckSignatureFrom(c) != nil {
			return nil, errors.New(T(lang, "ca.root_not_ca"))
		}
		root = c
		if ca.RootCert, err = put("cert", id+" root", rootCert); err != nil {
			return ids, err
		}
		if ca.RootKey, err = put("key", id+" root key", rootKey); err != nil {
			return ids, err
		}
	}
	if intCert != nil {
		c, _, err := checkPair(intCert, intKey)
		if err != nil {
			return ids, fmt.Errorf("intermediate: %w", err)
		}
		if !c.IsCA {
			return ids, errors.New(T(lang, "ca.int_not_ca"))
		}
		if root == nil && ca.RootCert != "" {
			if b, err := s.cfg.Applier.BlobData(ctx, ca.RootCert); err == nil {
				if cs, err := parseCerts(b); err == nil {
					root = cs[0]
				}
			}
		}
		if root == nil {
			return ids, errors.New(T(lang, "ca.int_needs_root"))
		}
		if c.CheckSignatureFrom(root) != nil {
			return ids, errors.New(T(lang, "ca.int_not_signed"))
		}
		if ca.IntermediateCert, err = put("cert", id+" intermediate", intCert); err != nil {
			return ids, err
		}
		if ca.IntermediateKey, err = put("key", id+" intermediate key", intKey); err != nil {
			return ids, err
		}
	} else if root != nil {
		// A new root invalidates a previously imported intermediate.
		ca.IntermediateCert, ca.IntermediateKey = "", ""
	}
	return ids, nil
}

func (s *Server) caDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("ca")
	lang := pickLang(r)
	if id == model.LocalCAID {
		s.fail(w, r, http.StatusUnprocessableEntity, T(lang, "ca.local_fixed"))
		return
	}
	err := s.changePKI(r, "delete CA "+id, nil, func(p *model.PKI) error {
		for i := range p.CAs {
			if p.CAs[i].ID == id {
				p.CAs = append(p.CAs[:i], p.CAs[i+1:]...)
				return nil
			}
		}
		return errors.New(T(lang, "err.not_found"))
	})
	if err != nil {
		s.fail(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.auditLog(r, "pki.ca.delete", id, "")
	s.redirect(w, r, "/pki?saved=deleted")
}

// ---------- ACME server ----------

func (s *Server) acmeServerSave(w http.ResponseWriter, r *http.Request) {
	as := model.ACMEServer{
		Enabled:       r.FormValue("enabled") == "on",
		Host:          strings.ToLower(strings.TrimSpace(r.FormValue("host"))),
		CAID:          strings.TrimSpace(r.FormValue("ca_id")),
		Lifetime:      strings.TrimSpace(r.FormValue("lifetime")),
		Resolvers:     splitList(r.FormValue("resolvers")),
		Challenges:    r.Form["challenges"],
		AllowWildcard: r.FormValue("allow_wildcard") == "on",
		AllowDomains:  splitList(r.FormValue("allow_domains")),
		AllowIPRanges: splitList(r.FormValue("allow_ip_ranges")),
		DenyDomains:   splitList(r.FormValue("deny_domains")),
		LANOnly:       r.FormValue("lan_only") == "on",
	}
	err := s.changePKI(r, "update ACME server", nil, func(p *model.PKI) error {
		p.ACMEServer = as
		return nil
	})
	if err != nil {
		d := s.pkiData(r.Context())
		d.ACME, d.Error = as, err.Error()
		for _, c := range as.Challenges {
			d.Challenges[c] = true
		}
		s.render(w, http.StatusUnprocessableEntity, "pki", s.page(r, "pki", d))
		return
	}
	s.auditLog(r, "pki.acme_server", as.Host, fmt.Sprintf("enabled=%v", as.Enabled))
	s.redirect(w, r, "/pki?saved=1#acme")
}
