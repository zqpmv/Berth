package model

import (
	"fmt"
	"net/url"
	"strings"
)

// OIDCConfig is single sign-on through an OpenID Connect provider
// (Authentik, Keycloak, Authelia…). The client secret is a blob ID.
type OIDCConfig struct {
	Enabled      bool     `json:"enabled"`
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty"` // blob (encrypted)
	Scopes       []string `json:"scopes"`
	ButtonLabel  string   `json:"button_label"`
	// Role mapping: the groups claim decides the role on every login.
	GroupsClaim  string   `json:"groups_claim"`
	AdminGroups  []string `json:"admin_groups,omitempty"`
	EditorGroups []string `json:"editor_groups,omitempty"`
	ViewerGroups []string `json:"viewer_groups,omitempty"`
	// DefaultRole for users in none of the groups; "" refuses them.
	DefaultRole string `json:"default_role"`
	// AutoCreate makes an account on first login; otherwise only users an
	// admin linked (same username) may sign in.
	AutoCreate bool `json:"auto_create"`
	// ExtraCA is a PEM bundle trusted for the provider besides the system
	// roots and the panel's own CAs (for a local IdP).
	ExtraCA string `json:"extra_ca,omitempty"`
	// PanelURL is the public base URL used for the redirect URI, e.g.
	// https://panel.home.lan. Empty = taken from the request.
	PanelURL string `json:"panel_url,omitempty"`
}

// Validate checks the settings before they are saved.
func (c OIDCConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("issuer must be an http(s) URL")
	}
	if strings.TrimSpace(c.ClientID) == "" {
		return fmt.Errorf("client ID is required")
	}
	switch c.DefaultRole {
	case "", "viewer", "editor", "admin":
	default:
		return fmt.Errorf("invalid default role")
	}
	if c.PanelURL != "" {
		if p, err := url.Parse(c.PanelURL); err != nil || p.Host == "" || (p.Scheme != "https" && p.Scheme != "http") {
			return fmt.Errorf("panel URL must be an http(s) URL")
		}
	}
	return nil
}

// RoleFor maps a user's groups to a role ("" = no access).
func (c OIDCConfig) RoleFor(groups []string) string {
	has := func(list []string) bool {
		for _, g := range groups {
			for _, x := range list {
				if strings.EqualFold(g, x) {
					return true
				}
			}
		}
		return false
	}
	switch {
	case has(c.AdminGroups):
		return "admin"
	case has(c.EditorGroups):
		return "editor"
	case has(c.ViewerGroups):
		return "viewer"
	}
	return c.DefaultRole
}

// BackupConfig is the automatic backup schedule.
type BackupConfig struct {
	Enabled       bool   `json:"enabled"`
	IntervalHours int    `json:"interval_hours"`
	Keep          int    `json:"keep"`
	Password      string `json:"password,omitempty"` // blob (encrypted)
}
