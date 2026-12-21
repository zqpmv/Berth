package apply

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/caddy-panel/caddy-panel/internal/caddyapi"
	"github.com/caddy-panel/caddy-panel/internal/caddycfg"
	"github.com/caddy-panel/caddy-panel/internal/model"
)

// CompileError is a fragment that Caddy's Caddyfile adapter or the panel's
// policy refused. Fragment is the text that was checked (for the editor).
type CompileError struct {
	Site     string
	Msg      string
	Fragment string
}

func (e *CompileError) Error() string {
	if e.Site != "" {
		return fmt.Sprintf("site %s: %s", e.Site, e.Msg)
	}
	return e.Msg
}

// Compile renders a site's fragment, has Caddy adapt it (POST /adapt) and
// stores the result in s.Opts.Compiled. Warnings from the adapter are
// returned for display.
func (a *Applier) Compile(ctx context.Context, s *model.Site, snippets []model.Snippet) ([]string, error) {
	st, err := a.st.Settings(ctx)
	if err != nil {
		return nil, err
	}
	return a.CompileOrder(ctx, s, snippets, st.Server.Order)
}

// CompileOrder is Compile with the given `order` global option lines (the
// Server page compiles with the order it is about to save).
func (a *Applier) CompileOrder(ctx context.Context, s *model.Site, snippets []model.Snippet, order []string) ([]string, error) {
	frag := caddycfg.SiteFragment(*s, snippets, order...)
	if frag == "" {
		s.Opts.Compiled = nil
		return nil, nil
	}
	ids := map[string]bool{}
	for _, sn := range snippets {
		ids[sn.ID] = true
		if err := caddycfg.CheckBraces(sn.Body); err != nil {
			return nil, &CompileError{Site: s.Name, Msg: "snippet " + sn.ID + ": " + err.Error(), Fragment: frag}
		}
	}
	if err := caddycfg.CheckBraces(s.Opts.Extra); err != nil {
		return nil, &CompileError{Site: s.Name, Msg: "Caddyfile fragment: " + err.Error(), Fragment: frag}
	}
	for _, r := range s.Opts.Rules {
		if err := caddycfg.CheckBraces(r.Raw); err != nil {
			return nil, &CompileError{Site: s.Name, Msg: "rule " + r.ID + ": " + err.Error(), Fragment: frag}
		}
	}
	if err := caddycfg.CheckFragmentText(frag, ids); err != nil {
		return nil, &CompileError{Site: s.Name, Msg: err.Error(), Fragment: frag}
	}
	if err := caddycfg.CheckSecretRefs(frag, *s); err != nil {
		return nil, &CompileError{Site: s.Name, Msg: err.Error(), Fragment: frag}
	}
	out, warns, err := a.caddy.Adapt(ctx, []byte(frag), "text/caddyfile")
	if err != nil {
		msg := err.Error()
		var api *caddyapi.APIError
		if errors.As(err, &api) {
			msg = api.Message
		}
		return nil, &CompileError{Site: s.Name, Msg: cleanAdaptMsg(msg), Fragment: frag}
	}
	c, err := caddycfg.ExtractFragment(out, frag)
	if err != nil {
		return warns, &CompileError{Site: s.Name, Msg: err.Error(), Fragment: frag}
	}
	s.Opts.Compiled = c
	return warns, nil
}

// CompileAll recompiles every site that uses a fragment (after snippets
// change). The first failure is returned and nothing is changed.
func (a *Applier) CompileAll(ctx context.Context, sites []model.Site, snippets []model.Snippet) error {
	st, err := a.st.Settings(ctx)
	if err != nil {
		return err
	}
	return a.CompileAllOrder(ctx, sites, snippets, st.Server.Order)
}

// CompileAllOrder is CompileAll with the given order lines.
func (a *Applier) CompileAllOrder(ctx context.Context, sites []model.Site, snippets []model.Snippet, order []string) error {
	for i := range sites {
		if _, err := a.CompileOrder(ctx, &sites[i], snippets, order); err != nil {
			return err
		}
	}
	return nil
}

// CompileServer compiles the Server page's default error pages into
// o.Compiled (nil when there are none).
func (a *Applier) CompileServer(ctx context.Context, o *model.ServerOptions) error {
	if len(o.ErrorPages) == 0 {
		o.Compiled = nil
		return nil
	}
	s := caddycfg.ServerErrorSite(*o)
	if _, err := a.CompileOrder(ctx, &s, nil, o.Order); err != nil {
		if ce, ok := err.(*CompileError); ok {
			ce.Site = ""
		}
		return err
	}
	o.Compiled = s.Opts.Compiled
	return nil
}

// cleanAdaptMsg turns "adapting config using caddyfile: Caddyfile:5 - Error
// during parsing: ..." into "line 5: ...".
func cleanAdaptMsg(m string) string {
	m = strings.TrimPrefix(m, "adapting config using caddyfile: ")
	if rest, ok := strings.CutPrefix(m, "Caddyfile:"); ok {
		if i := strings.Index(rest, " "); i > 0 {
			line := rest[:i]
			msg := strings.TrimLeft(rest[i:], " -")
			msg = strings.TrimPrefix(msg, "Error during parsing: ")
			return "line " + line + ": " + msg
		}
	}
	return m
}
