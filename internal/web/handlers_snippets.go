package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/caddy-panel/caddy-panel/internal/apply"
	"github.com/caddy-panel/caddy-panel/internal/model"
)

func prettyJSON(raw []byte) string {
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "", "  ") != nil {
		return string(raw)
	}
	return buf.String()
}

// ---------- snippets ----------

type snippetsData struct {
	List     []model.Snippet
	UsedBy   map[string][]string // snippet → site names
	Edit     *model.Snippet
	New      bool
	Error    string
	Fragment string
	Saved    bool
}

// snippetUsers returns which sites import or invoke each snippet.
func snippetUsers(sites []model.Site, list []model.Snippet) map[string][]string {
	out := map[string][]string{}
	for _, sn := range list {
		needle := []string{"import " + sn.ID, "invoke " + sn.ID}
		for _, st := range sites {
			used := false
			for _, u := range st.Opts.Snippets {
				used = used || u.ID == sn.ID
			}
			text := st.Opts.Extra
			for _, r := range st.Opts.Rules {
				text += "\n" + r.Raw
			}
			for _, n := range needle {
				used = used || strings.Contains(text, n)
			}
			if used {
				out[sn.ID] = append(out[sn.ID], st.Name)
			}
		}
	}
	return out
}

func (s *Server) snippets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	list, _ := s.st.Snippets(ctx)
	sites, _ := s.st.Sites(ctx)
	d := snippetsData{List: list, UsedBy: snippetUsers(sites, list), Saved: r.URL.Query().Get("saved") == "1"}
	if id := r.PathValue("id"); id != "" {
		if id == "new" {
			d.Edit, d.New = &model.Snippet{Kind: model.SnippetImport}, true
		}
		for _, sn := range list {
			if sn.ID == id {
				sn := sn
				d.Edit = &sn
			}
		}
		if d.Edit == nil {
			s.fail(w, r, http.StatusNotFound, T(pickLang(r), "err.not_found"))
			return
		}
	}
	s.render(w, http.StatusOK, "snippets", s.page(r, "snippets", d))
}

// changeSnippets recompiles every site against the new snippet list and
// applies; nothing is saved if any site no longer compiles.
func (s *Server) changeSnippets(ctx context.Context, r *http.Request, list []model.Snippet, comment string) error {
	sites, err := s.st.Sites(ctx)
	if err != nil {
		return err
	}
	if err := s.cfg.Applier.CompileAll(ctx, sites, list); err != nil {
		return err
	}
	_, err = s.cfg.Applier.Change(ctx, s.actor(r), comment,
		func(d *model.Desired) error { d.Snippets, d.Sites = list, sites; return nil },
		func(ctx context.Context) error {
			if err := s.st.SaveSnippets(ctx, list); err != nil {
				return err
			}
			for i := range sites {
				if err := s.st.SaveSite(ctx, &sites[i]); err != nil {
					return err
				}
			}
			return nil
		})
	return err
}

func (s *Server) snippetSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	list, _ := s.st.Snippets(ctx)
	sn := model.Snippet{ID: strings.ToLower(trimmed(r, "id")), Kind: r.FormValue("kind"), Description: trimmed(r, "description"),
		Body: strings.TrimSpace(strings.ReplaceAll(r.FormValue("body"), "\r\n", "\n"))}
	old := r.FormValue("old")
	fail := func(err error) {
		sites, _ := s.st.Sites(ctx)
		d := snippetsData{List: list, UsedBy: snippetUsers(sites, list), Edit: &sn, New: old == "", Error: err.Error()}
		var ce *apply.CompileError
		if errors.As(err, &ce) {
			d.Error, d.Fragment = ce.Error(), ce.Fragment
		}
		s.render(w, http.StatusUnprocessableEntity, "snippets", s.page(r, "snippets", d))
	}
	if err := sn.Validate(); err != nil {
		fail(err)
		return
	}
	if old != "" && old != sn.ID {
		fail(errors.New(T(pickLang(r), "sn.no_rename")))
		return
	}
	next := []model.Snippet{}
	for _, x := range list {
		if x.ID == sn.ID {
			if old == "" {
				fail(errors.New(T(pickLang(r), "sn.exists", sn.ID)))
				return
			}
			continue
		}
		next = append(next, x)
	}
	next = append(next, sn)
	sort.Slice(next, func(i, j int) bool { return next[i].ID < next[j].ID })
	// Check the body alone too, so errors in unused snippets surface now.
	probe := model.Site{ID: "snippet-check", Name: "snippet " + sn.ID, Hosts: []string{"snippet.invalid"}}
	if sn.Kind == model.SnippetImport {
		probe.Opts.Snippets = []model.SnippetUse{{ID: sn.ID}}
	} else {
		probe.Opts.Extra = "invoke " + sn.ID
	}
	if _, err := s.cfg.Applier.Compile(ctx, &probe, next); err != nil {
		fail(err)
		return
	}
	if err := s.changeSnippets(ctx, r, next, "snippet "+sn.ID); err != nil {
		fail(err)
		return
	}
	s.auditLog(r, "snippet.save", sn.ID, "")
	s.redirect(w, r, "/snippets?saved=1")
}

func (s *Server) snippetDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	list, _ := s.st.Snippets(ctx)
	sites, _ := s.st.Sites(ctx)
	if users := snippetUsers(sites, list)[id]; len(users) > 0 {
		s.fail(w, r, http.StatusConflict, T(pickLang(r), "common.used_by", strings.Join(users, ", ")))
		return
	}
	var next []model.Snippet
	for _, x := range list {
		if x.ID != id {
			next = append(next, x)
		}
	}
	if err := s.changeSnippets(ctx, r, next, "delete snippet "+id); err != nil {
		s.fail(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.auditLog(r, "snippet.delete", id, "")
	s.redirect(w, r, "/snippets")
}

// ---------- modules ----------

type modulesData struct {
	Version string
	Groups  []moduleGroup
	Total   int
}

type moduleGroup struct {
	Namespace string
	Modules   []string
}

func (s *Server) modules(w http.ResponseWriter, r *http.Request) {
	st := s.cfg.Applier.Status()
	d := modulesData{Version: st.Version, Total: len(st.Modules)}
	idx := map[string]int{}
	for _, m := range st.Modules {
		ns := m
		if i := strings.LastIndex(m, "."); i > 0 {
			ns = m[:i]
		}
		if _, ok := idx[ns]; !ok {
			idx[ns] = len(d.Groups)
			d.Groups = append(d.Groups, moduleGroup{Namespace: ns})
		}
		g := &d.Groups[idx[ns]]
		g.Modules = append(g.Modules, m)
	}
	sort.Slice(d.Groups, func(i, j int) bool { return d.Groups[i].Namespace < d.Groups[j].Namespace })
	s.render(w, http.StatusOK, "modules", s.page(r, "modules", d))
}

// ---------- raw global apps ----------

type rawAppsData struct {
	Text    string
	Error   string
	Saved   bool
	Preview *apply.Preview
}

func (s *Server) rawApps(w http.ResponseWriter, r *http.Request) {
	st, _ := s.st.Settings(r.Context())
	d := rawAppsData{Text: "{}", Saved: r.URL.Query().Get("saved") == "1"}
	if len(st.RawApps) > 0 {
		d.Text = prettyJSON(st.RawApps)
	}
	s.render(w, http.StatusOK, "raw_apps", s.page(r, "settings", d))
}

func (s *Server) rawAppsSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	text := strings.TrimSpace(r.FormValue("apps"))
	d := rawAppsData{Text: text}
	raw, err := model.ParseRawApps(text)
	if err == nil {
		st, _ := s.st.Settings(ctx)
		st.RawApps = raw
		if r.FormValue("preview") == "1" {
			var desired model.Desired
			if desired, err = s.cfg.Applier.Desired(ctx); err == nil {
				desired.Settings = st
				d.Preview, err = s.cfg.Applier.Preview(ctx, desired)
			}
		} else {
			_, err = s.cfg.Applier.Change(ctx, s.actor(r), "raw JSON apps",
				func(d *model.Desired) error { d.Settings.RawApps = raw; return nil },
				func(ctx context.Context) error { return s.st.SaveSettings(ctx, st) })
			if err == nil {
				s.auditLog(r, "settings.raw_apps", "apps", "")
				s.redirect(w, r, "/settings/raw?saved=1")
				return
			}
		}
	}
	status := http.StatusOK
	if err != nil {
		d.Error, status = err.Error(), http.StatusUnprocessableEntity
	}
	s.render(w, status, "raw_apps", s.page(r, "settings", d))
}
