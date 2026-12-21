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
	// Hosts the panel serves itself can never go to a container.
	reserved := map[string]string{}
	if st.PanelHost != "" {
		reserved[st.PanelHost] = "the panel"
	}
	if st.RootPublishing && st.RootHost != "" {
		reserved[st.RootHost] = "the root CA page"
	}
	if pki, err := r.st.PKI(ctx); err == nil && pki.ACMEServer.Enabled {
		reserved[pki.ACMEServer.Host] = "the ACME server"
	}
	changes, skipped := plan(list, sites, base, reserved)
	res.Skipped = skipped
	if len(changes) == 0 {
		return res
	}
	// One change for the whole pass; if Caddy or the panel refuses it, each
	// site is tried on its own, so one bad container cannot hold back the
	// others.
	applied := changes
	if err := r.apply(ctx, changes); err != nil {
		if len(changes) == 1 {
			res.Err = err.Error()
			r.log.Warn("auto-publish failed", "err", err)
			return res
		}
		applied = nil
		for _, c := range changes {
			if err := r.apply(ctx, []change{c}); err != nil {
				res.Skipped = append(res.Skipped, c.site.Name+": "+err.Error())
				r.log.Warn("auto-publish failed", "site", c.site.Name, "err", err)
				continue
			}
			applied = append(applied, c)
		}
		if len(applied) == 0 {
			res.Err = err.Error()
			return res
		}
	}
	var names []string
	for _, c := range applied {
		host := c.site.Hosts[0]
		names = append(names, host)
		switch c.kind {
		case created:
			res.Created = append(res.Created, host)
		case updated:
			res.Updated = append(res.Updated, host)
		case paused:
			res.Paused = append(res.Paused, host)
		}
	}
	if err := r.st.Audit(ctx, store.AuditEntry{Username: Actor.Username, Action: "site.autopublish", Target: strings.Join(names, ", ")}); err != nil {
		r.log.Error("audit write failed", "err", err)
	}
	r.log.Info("auto-publish", "created", res.Created, "updated", res.Updated, "paused", res.Paused)
	return res
}

const (
	created = iota
	updated
	paused
)

// change is one site auto-publish wants to save.
type change struct {
	site model.Site
	kind int
}

// apply pushes the sites as one config change and saves them.
func (r *Reconciler) apply(ctx context.Context, changes []change) error {
	var names []string
	for _, c := range changes {
		names = append(names, c.site.Hosts[0])
	}
	_, err := r.ap.Change(ctx, Actor, "auto-publish: "+strings.Join(names, ", "),
		func(m *model.Desired) error {
			for _, c := range changes {
				found := false
				for i := range m.Sites {
					if m.Sites[i].ID == c.site.ID {
						m.Sites[i], found = c.site, true
					}
				}
				if !found {
					m.Sites = append(m.Sites, c.site)
				}
			}
			return nil
		},
		func(ctx context.Context) error {
			for i := range changes {
				if err := r.st.SaveSite(ctx, &changes[i].site); err != nil {
					return err
				}
			}
			return nil
		})
	return err
}

// plan compares the labelled containers with the sites and returns what to
// save and what was skipped ("container: reason"). A host goes to the first
// container that asks for it (by name): hosts of existing sites, hosts the
// panel serves itself (reserved, host → who) and hosts already given out in
// this pass are taken.
func plan(list []discovery.Container, sites []model.Site, base string, reserved map[string]string) (changes []change, skipped []string) {
	taken := map[string]string{}
	for h, who := range reserved {
		taken[h] = who
	}
	byContainer := map[string]*model.Site{}
	for i := range sites {
		for _, h := range sites[i].Hosts {
			taken[h] = "site " + sites[i].Name
		}
		if sites[i].ContainerName != "" {
			byContainer[sites[i].ContainerName] = &sites[i]
		}
	}
	list = append([]discovery.Container(nil), list...)
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	labelled := map[string]bool{}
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
			skipped = append(skipped, c.Name+": "+err.Error())
			continue
		}
		if cur == nil {
			conflict := ""
			for _, h := range want.Hosts {
				if who, ok := taken[h]; ok {
					conflict = h + " is already used by " + who
					break
				}
			}
			if conflict != "" {
				skipped = append(skipped, c.Name+": "+conflict)
				continue
			}
			for _, h := range want.Hosts {
				taken[h] = "container " + c.Name
			}
			changes = append(changes, change{*want, created})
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
			changes = append(changes, change{up, updated})
		}
	}
	// Label removed from a running container: pause the site it created.
	for _, c := range list {
		cur := byContainer[c.Name]
		if cur != nil && cur.FromLabels && cur.Enabled && !labelled[c.Name] {
			up := *cur
			up.Enabled = false
			changes = append(changes, change{up, paused})
		}
	}
	return changes, skipped
}
