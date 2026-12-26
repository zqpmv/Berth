package web

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zqpmv/Berth/internal/store"
)

// REST API for the client certificates (administrators only).

type apiClientCert struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	Serial    string     `json:"serial"`
	Status    string     `json:"status"` // valid | revoked | expired
	Soon      bool       `json:"expires_soon"`
	NotBefore time.Time  `json:"not_before"`
	NotAfter  time.Time  `json:"not_after"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

func apiClientCertOf(c store.ClientCert, now time.Time, warnDays int) apiClientCert {
	out := apiClientCert{Soon: expiresSoon(c, now, warnDays), ID: c.ID, Name: c.Name, Serial: c.Serial, Status: "valid", NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		CreatedBy: c.CreatedBy, CreatedAt: c.CreatedAt, RevokedAt: c.RevokedAt}
	switch {
	case c.RevokedAt != nil:
		out.Status = "revoked"
	case !now.Before(c.NotAfter):
		out.Status = "expired"
	}
	return out
}

func (s *Server) apiClientCerts(w http.ResponseWriter, r *http.Request) {
	certs, err := s.st.ClientCerts(r.Context())
	if err != nil {
		apiErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, now, warn := []apiClientCert{}, time.Now(), s.certWarnDays(r.Context())
	for _, c := range certs {
		out = append(out, apiClientCertOf(c, now, warn))
	}
	apiJSON(w, http.StatusOK, out)
}

// apiClientIssued is the answer to issuing: the only time the key, the
// password and the files exist outside the client.
type apiClientIssued struct {
	Certificate apiClientCert `json:"certificate"`
	CertPEM     string        `json:"cert_pem"`
	KeyPEM      string        `json:"key_pem"`
	CAPEM       string        `json:"ca_pem"`
	Password    string        `json:"p12_password"`
	P12         string        `json:"p12"`        // base64
	P12Legacy   string        `json:"p12_legacy"` // base64
}

func (s *Server) apiClientIssue(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
		Days int    `json:"days"`
	}
	if err := decodeJSON(r, &in); err != nil {
		apiErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Days == 0 {
		in.Days = 365
	}
	b, err := s.issueClient(r, strings.TrimSpace(in.Name), in.Days, nil)
	if err != nil {
		apiChangeErr(w, err)
		return
	}
	s.apiIssued(w, r, b)
}

func (s *Server) apiIssued(w http.ResponseWriter, r *http.Request, b *clientBundle) {
	ca, _ := s.st.ClientCA(r.Context())
	apiJSON(w, http.StatusCreated, apiClientIssued{Certificate: apiClientCertOf(*b.Rec, time.Now(), s.certWarnDays(r.Context())),
		CertPEM: b.Rec.CertPEM, KeyPEM: b.KeyPEM, CAPEM: ca.CertPEM, Password: b.Password,
		P12: base64.StdEncoding.EncodeToString(b.P12), P12Legacy: base64.StdEncoding.EncodeToString(b.P12Legacy)})
}

// apiClientByID answers 404 itself when the certificate does not exist.
func (s *Server) apiClientByID(w http.ResponseWriter, r *http.Request) *store.ClientCert {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	cert, err := s.clientCert(r.Context(), id)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, err.Error())
		return nil
	}
	if cert == nil {
		apiErr(w, http.StatusNotFound, "client certificate not found")
	}
	return cert
}

// apiClientReissue issues a certificate in place of an existing one, which
// is revoked.
func (s *Server) apiClientReissue(w http.ResponseWriter, r *http.Request) {
	cert := s.apiClientByID(w, r)
	if cert == nil {
		return
	}
	b, err := s.reissueClient(r, cert)
	if errors.Is(err, errClientRevoked) {
		apiErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		apiChangeErr(w, err)
		return
	}
	s.apiIssued(w, r, b)
}

func (s *Server) apiClientRevoke(w http.ResponseWriter, r *http.Request) {
	cert := s.apiClientByID(w, r)
	if cert == nil {
		return
	}
	if err := s.revokeClient(r, cert); err != nil {
		apiChangeErr(w, err)
		return
	}
	apiJSON(w, http.StatusOK, changeResp{OK: true})
}

func (s *Server) apiClientDelete(w http.ResponseWriter, r *http.Request) {
	cert := s.apiClientByID(w, r)
	if cert == nil {
		return
	}
	if err := s.deleteClient(r, cert); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errClientStillValid) {
			status = http.StatusConflict
		}
		apiErr(w, status, err.Error())
		return
	}
	apiJSON(w, http.StatusOK, changeResp{OK: true})
}

func (s *Server) apiClientCARotate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Confirm    string `json:"confirm"`
		KeepIssued bool   `json:"keep_issued"`
	}
	if err := decodeJSON(r, &in); err != nil {
		apiErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Confirm != "ROTATE" {
		apiErr(w, http.StatusUnprocessableEntity, `this replaces the client authority and, without "keep_issued": true, revokes every issued certificate; send {"confirm": "ROTATE"}`)
		return
	}
	revoked, err := s.rotateClientCA(r, in.KeepIssued)
	if err != nil {
		apiChangeErr(w, err)
		return
	}
	ca, _ := s.st.ClientCA(r.Context())
	apiJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": revoked, "ca_pem": ca.CertPEM})
}
