// Package autopub publishes containers labelled berth.enable=true
// (Settings.AutoPublish, off by default). Sites it creates are marked
// FromLabels; they follow label changes and are disabled, not deleted, when
// the label goes away.
package autopub

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/caddy-panel/caddy-panel/internal/apply"
	"github.com/caddy-panel/caddy-panel/internal/discovery"
	"github.com/caddy-panel/caddy-panel/internal/model"
	"github.com/caddy-panel/caddy-panel/internal/store"
)

// Actor is how auto-publish appears in history and audit.
var Actor = apply.Actor{Username: "auto-publish"}

// Result is the outcome of the last reconciliation (shown in Settings).
type Result struct {
	At      time.Time
	Created []string
	Updated []string
	Paused  []string
	Skipped []string // "container: reason"
	Err     string
}

// Reconciler matches labelled containers with sites.
type Reconciler struct {
	st   *store.Store
	ap   *apply.Applier
	disc *discovery.Service
	log  *slog.Logger

	mu   sync.Mutex
	last Result
}

// New creates a reconciler.
func New(st *store.Store, ap *apply.Applier, disc *discovery.Service, log *slog.Logger) *Reconciler {
	return &Reconciler{st: st, ap: ap, disc: disc, log: log}
}

// Last returns the latest result.
func (r *Reconciler) Last() Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// Run reconciles after container changes (debounced) and every minute.
func (r *Reconciler) Run(ctx context.Context) {
	ch, cancel := r.disc.Subscribe()
	defer cancel()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			debounce = time.After(2 * time.Second)
		case <-debounce:
			r.Reconcile(ctx)
		case <-tick.C:
			r.Reconcile(ctx)
		}
	}
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Wanted is the site a labelled container asks for.
func Wanted(c discovery.Container, base string) (*model.Site, error) {
	host := strings.ToLower(strings.TrimSpace(c.Labels[discovery.LabelHost]))
	if host == "" {
		sub := discovery.DefaultSubdomain(c)
		if base == "" {
			return nil, fmt.Errorf("no base domain configured and no %s label", discovery.LabelHost)
		}
		host = sub + "." + base
	}
	p, ok := discovery.BestPort(c)
	if !ok {
		return nil, fmt.Errorf("no HTTP port found; set %s", discovery.LabelPort)
	}
	scheme := model.SchemeHTTP
	_, _, sch := discovery.LabelHints(c.Labels)
	if sch == "https" || (sch == "" && p.Protocol == discovery.ProtoHTTPS) {
		scheme = model.SchemeHTTPS
	}
	lan := true
	if v, set := c.Labels[discovery.LabelLANOnly]; set {
		lan = truthy(v)
	}
	s := &model.Site{
		ID: uuid.NewString(), Name: c.Name, Hosts: []string{host}, Enabled: true,
		LANOnly: lan, ContainerName: c.Name, FromLabels: true,
		Upstreams: []model.Upstream{{Dial: c.Name + ":" + strconv.Itoa(p.Port), Scheme: scheme,
			InsecureSkipVerify: scheme == model.SchemeHTTPS}},
	}
	switch tls := model.TLSMode(strings.TrimSpace(c.Labels[discovery.LabelTLS])); tls {
	case "", model.TLSInternal, model.TLSNone, model.TLSPublicACME:
		s.TLSMode = tls
	default:
		return nil, fmt.Errorf("label %s=%s: use internal, public_acme or none", discovery.LabelTLS, tls)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return s, nil
}

// Reconcile runs one pass. It does nothing while auto-publish is off.
func (r *Reconciler) Reconcile(ctx context.Context) Result {
	res := Result{At: time.Now()}
	defer func() {
		r.mu.Lock()
		r.last = res
		r.mu.Unlock()
	}()
	st, err := r.st.Settings(ctx)
	if err != nil || !st.AutoPublish {
		if err != nil {
			res.Err = err.Error()
		}
		return res
	}
	list, _, err := r.disc.Snapshot()
	if err != nil {
		res.Err = err.Error()
		return res
	}
	sites, err := r.st.Sites(ctx)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	bds, _ := r.st.BaseDomains(ctx)
	base := ""
	for _, b := range bds {
		if b.IsDefault || base == "" {
			base = b.Domain
		}
	}
	byContainer := map[string]*model.Site{}
	for i := range sites {
		if sites[i].ContainerName != "" {
			byContainer[sites[i].ContainerName] = &sites[i]
		}
	}
	var changed []model.Site
	labelled := map[string]bool{}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	for _, c := range list {
		if !truthy(c.Labels[discovery.LabelEnable]) {
			continue
		}
		labelled[c.Name] = true
		if !c.Running() {
			continue
		}
		want, err := Wanted(c, base)
		cur := byContainer[c.Name]
		if err != nil {
			res.Skipped = append(res.Skipped, c.Name+": "+err.Error())
			continue
		}
		if cur == nil {
			if owner, _ := r.st.HostOwner(ctx, want.Hosts[0]); owner != "" {
				res.Skipped = append(res.Skipped, c.Name+": "+want.Hosts[0]+" is already used by "+owner)
				continue
			}
			changed = append(changed, *want)
			res.Created = append(res.Created, want.Hosts[0])
			continue
		}
		if !cur.FromLabels {
			continue // published by hand: the user owns it
		}
		up := *cur
		up.Upstreams = append([]model.Upstream(nil), cur.Upstreams...)
		dirty := !up.Enabled
		up.Enabled = true
		if len(up.Upstreams) == 1 && (up.Upstreams[0].Dial != want.Upstreams[0].Dial || up.Upstreams[0].Scheme != want.Upstreams[0].Scheme) {
			up.Upstreams[0].Dial, up.Upstreams[0].Scheme = want.Upstreams[0].Dial, want.Upstreams[0].Scheme
			up.Upstreams[0].InsecureSkipVerify = want.Upstreams[0].InsecureSkipVerify
			dirty = true
		}
		if dirty {
			changed = append(changed, up)
			res.Updated = append(res.Updated, up.Hosts[0])
		}
	}
	// Label removed from a running container: pause the site it created.
	for _, c := range list {
		cur := byContainer[c.Name]
		if cur != nil && cur.FromLabels && cur.Enabled && !labelled[c.Name] {
			up := *cur
			up.Enabled = false
			changed = append(changed, up)
			res.Paused = append(res.Paused, up.Hosts[0])
		}
	}
	if len(changed) == 0 {
		return res
	}
	var names []string
	for _, s := range changed {
		names = append(names, s.Hosts[0])
	}
	summary := "auto-publish: " + strings.Join(names, ", ")
	_, err = r.ap.Change(ctx, Actor, summary,
		func(m *model.Desired) error {
			for _, s := range changed {
				found := false
				for i := range m.Sites {
					if m.Sites[i].ID == s.ID {
						m.Sites[i], found = s, true
					}
				}
				if !found {
					m.Sites = append(m.Sites, s)
				}
			}
			return nil
		},
		func(ctx context.Context) error {
			for i := range changed {
				if err := r.st.SaveSite(ctx, &changed[i]); err != nil {
					return err
				}
			}
			return nil
		})
	if err != nil {
		res.Err = err.Error()
		res.Created, res.Updated, res.Paused = nil, nil, nil
		r.log.Warn("auto-publish failed", "err", err)
		return res
	}
	if err := r.st.Audit(ctx, store.AuditEntry{Username: Actor.Username, Action: "site.autopublish", Target: strings.Join(names, ", ")}); err != nil {
		r.log.Error("audit write failed", "err", err)
	}
	r.log.Info("auto-publish", "created", res.Created, "updated", res.Updated, "paused", res.Paused)
	return res
}
