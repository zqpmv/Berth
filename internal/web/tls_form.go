package web

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/caddy-panel/caddy-panel/internal/model"
)

// tlsForm feeds the shared "tls-fields" template: a mode select plus the
// CA / certificate source / uploaded certificate it needs.
type tlsForm struct {
	Choice   model.TLSChoice // as stored (not resolved)
	Inherit  bool            // offer "default"
	NoCustom bool            // hide "own files" (global default)
	Offline  bool
	PKI      model.PKI
	Prefix   string // input name prefix
}

// LocalIssuers / PublicIssuers split the source directory for the selects.
func (f tlsForm) LocalIssuers() []model.Issuer  { return f.issuers(false) }
func (f tlsForm) PublicIssuers() []model.Issuer { return f.issuers(true) }

func (f tlsForm) issuers(public bool) []model.Issuer {
	var out []model.Issuer
	for _, i := range f.PKI.Issuers {
		if i.Public == public {
			out = append(out, i)
		}
	}
	return out
}

func (s *Server) newTLSForm(ctx context.Context, ch model.TLSChoice, inherit bool) tlsForm {
	st, _ := s.st.Settings(ctx)
	p, _ := s.st.PKI(ctx)
	return tlsForm{Choice: ch, Inherit: inherit, Offline: st.Offline, PKI: p}
}

func siteChoice(s model.Site) model.TLSChoice {
	return model.TLSChoice{Mode: s.TLSMode, CAID: s.CAID, Issuer: s.IssuerID, Cert: s.CertID, Fallback: s.FallbackInternal}
}

func setSiteChoice(s *model.Site, c model.TLSChoice) {
	s.TLSMode, s.CAID, s.IssuerID, s.CertID, s.FallbackInternal = c.Mode, c.CAID, c.Issuer, c.Cert, c.Fallback
}

// parseTLSChoice reads the tls-fields inputs and keeps only the parameter
// that belongs to the chosen mode.
func parseTLSChoice(r *http.Request, prefix string) model.TLSChoice {
	v := func(k string) string { return strings.TrimSpace(r.FormValue(prefix + k)) }
	c := model.TLSChoice{Mode: model.TLSMode(v("tls"))}
	switch c.Mode {
	case model.TLSInternal:
		c.CAID = v("ca_id")
		if c.CAID == model.LocalCAID {
			c.CAID = ""
		}
	case model.TLSLocalACME:
		c.Issuer, c.Fallback = v("issuer_local"), v("fallback") == "on"
	case model.TLSPublicACME:
		c.Issuer, c.Fallback = v("issuer_public"), v("fallback") == "on"
	case model.TLSCustom:
		c.Cert = v("cert_id")
	}
	return c
}

// checkTLSChoice validates a stored choice against the PKI and offline mode.
func (s *Server) checkTLSChoice(ctx context.Context, lang string, c model.TLSChoice) error {
	if !c.Mode.Valid() {
		return errors.New(T(lang, "err.bad_tls"))
	}
	if c.Mode == model.TLSInherit {
		return nil
	}
	st, _ := s.st.Settings(ctx)
	p, _ := s.st.PKI(ctx)
	resolved := (&model.Site{TLSMode: c.Mode, CAID: c.CAID, IssuerID: c.Issuer, CertID: c.Cert}).ResolveTLS(model.Settings{}, &p)
	if st.Offline && resolved.NeedsInternet(&p) {
		return errors.New(T(lang, "tls.offline_blocked"))
	}
	return resolved.CheckRefs(&p)
}
