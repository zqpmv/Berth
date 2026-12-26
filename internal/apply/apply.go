// Package apply turns the stored model into a running Caddy config: it
// generates JSON, pushes it, records versions, rolls back and resyncs.
package apply

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zqpmv/Berth/internal/caddyapi"
	"github.com/zqpmv/Berth/internal/caddycfg"
	"github.com/zqpmv/Berth/internal/clientpki"
	"github.com/zqpmv/Berth/internal/model"
	"github.com/zqpmv/Berth/internal/secret"
	"github.com/zqpmv/Berth/internal/store"
)

// Actor is who triggered a change (nil UserID = the panel itself).
type Actor struct {
	UserID   *int64
	Username string
	IP       string
}

// System is the actor for automatic actions.
var System = Actor{Username: "system"}

// Status is shown on the overview page.
type Status struct {
	Reachable  bool
	InSync     bool
	LastCheck  time.Time
	LastApply  time.Time
	LastError  string
	Version    string // from CADDY_INFO_DIR/version
	Modules    []string
	UpSince    time.Time // first successful contact since the panel started
	ResyncedAt time.Time
}

// Snapshot is stored with each version so rollback restores the model.
type Snapshot struct {
	Settings model.Settings  `json:"settings"`
	Sites    []model.Site    `json:"sites"`
	PKI      *model.PKI      `json:"pki,omitempty"` // nil in versions made before stage 3
	Snippets []model.Snippet `json:"snippets,omitempty"`
}

// Preview describes what a change would do.
type Preview struct {
	Config       []byte
	Diff         []DiffLine
	Changed      bool
	AddedHosts   []string
	RemovedHosts []string
	NewCerts     []string // hosts that will get a new certificate
}

// Applier serializes all config changes.
type Applier struct {
	st      *store.Store
	caddy   *caddyapi.Client
	log     *slog.Logger
	infoDir string
	box     *secret.Box
	files   string
	logs    string

	mu     sync.Mutex // one change at a time
	smu    sync.RWMutex
	status Status
}

// New creates an applier. infoDir holds version/modules files written by the
// Caddy container at start (may be empty).
func New(st *store.Store, c *caddyapi.Client, infoDir string, log *slog.Logger) *Applier {
	return &Applier{st: st, caddy: c, infoDir: infoDir, log: log, files: caddycfg.DefaultFilesDir}
}

// WithFiles sets the encryption box for keys/credentials and the directory
// shared with Caddy where PEM files are written.
func (a *Applier) WithFiles(box *secret.Box, dir string) *Applier {
	a.box = box
	if dir != "" {
		a.files = dir
	}
	return a
}

// WithLogs sets Caddy's log directory (same path in both containers; the
// panel reads it for the Logs page). Empty disables file logs.
func (a *Applier) WithLogs(dir string) *Applier {
	a.logs = dir
	return a
}

// LogDir is Caddy's log directory ("" when file logs are off).
func (a *Applier) LogDir() string { return a.logs }

// CanStoreSecrets reports whether an encryption key is configured.
func (a *Applier) CanStoreSecrets() bool { return a.box != nil }

// FilesDir is where PEM files are materialized.
func (a *Applier) FilesDir() string { return a.files }

// Status returns the latest status.
func (a *Applier) Status() Status {
	a.smu.RLock()
	defer a.smu.RUnlock()
	return a.status
}

func (a *Applier) setStatus(f func(*Status)) {
	a.smu.Lock()
	f(&a.status)
	a.smu.Unlock()
}

// Desired loads the current model from the store.
func (a *Applier) Desired(ctx context.Context) (model.Desired, error) {
	st, err := a.st.Settings(ctx)
	if err != nil {
		return model.Desired{}, err
	}
	sites, err := a.st.Sites(ctx)
	if err != nil {
		return model.Desired{}, err
	}
	pki, err := a.st.PKI(ctx)
	if err != nil {
		return model.Desired{}, err
	}
	snippets, err := a.st.Snippets(ctx)
	if err != nil {
		return model.Desired{}, err
	}
	d := model.Desired{Settings: st, Sites: sites, PKI: pki, FilesDir: a.files, Snippets: snippets, LogDir: a.logs}
	if d.Clients, err = a.ClientTrust(ctx); err != nil {
		return model.Desired{}, err
	}
	return d, a.LoadSecrets(ctx, &d)
}

// ClientTrust loads the panel's client authority and the certificates it
// issued that are neither revoked nor expired.
func (a *Applier) ClientTrust(ctx context.Context) (model.ClientTrust, error) {
	ca, err := a.st.ClientCA(ctx)
	if err != nil || ca.CertPEM == "" {
		return model.ClientTrust{}, err
	}
	certs, err := a.st.ClientCerts(ctx)
	if err != nil {
		return model.ClientTrust{}, err
	}
	t := model.ClientTrust{CACert: ca.CertPEM}
	now := time.Now()
	for _, c := range certs {
		if c.Active(now) {
			t.Leaves = append(t.Leaves, c.CertPEM)
		}
	}
	t.OldCAs = clientpki.LiveAuthorities(ca.Previous, t.Leaves, now)
	return t, nil
}

// LoadSecrets decrypts the secret blobs the PKI references. Missing or
// undecryptable secrets are left out; Build then reports them by name.
func (a *Applier) LoadSecrets(ctx context.Context, d *model.Desired) error {
	d.Secrets = map[string]string{}
	for _, is := range d.PKI.Issuers {
		for _, id := range []string{is.EABMacKey, is.DNSCredentials} {
			if id == "" {
				continue
			}
			v, err := a.BlobData(ctx, id)
			if err != nil {
				a.log.Warn("secret unavailable", "blob", id, "err", err)
				continue
			}
			d.Secrets[id] = string(v)
		}
	}
	for _, id := range caddycfg.SecretIDs(d.Sites) {
		v, err := a.BlobData(ctx, id)
		if err != nil {
			a.log.Warn("secret unavailable", "blob", id, "err", err)
			continue
		}
		d.Secrets[id] = string(v)
	}
	return nil
}

// PutBlob stores an uploaded file or credential. Keys and secrets are
// encrypted and need an encryption key; certificates are stored as-is.
func (a *Applier) PutBlob(ctx context.Context, kind, name string, data []byte) (string, error) {
	sum := sha256.Sum256(data)
	b := store.Blob{Kind: kind, Name: name, Data: data, SHA256: hex.EncodeToString(sum[:])}
	if kind != "cert" {
		sealed, err := a.box.Seal(data)
		if err != nil {
			return "", err
		}
		b.Data, b.Encrypted = sealed, true
	}
	return a.st.PutBlob(ctx, b)
}

// BlobData returns a blob's plaintext.
func (a *Applier) BlobData(ctx context.Context, id string) ([]byte, error) {
	b, err := a.st.Blob(ctx, id)
	if err != nil {
		return nil, err
	}
	if !b.Encrypted {
		return b.Data, nil
	}
	return a.box.Open(b.Data)
}

// Materialize writes every PEM file the PKI references into the shared
// directory and removes files that are no longer referenced.
func (a *Applier) Materialize(ctx context.Context, p model.PKI, sites ...model.Site) error {
	blobs := p.Blobs()
	for _, s := range sites {
		if id := s.Opts.Proxy.TrustPoolPEM; id != "" {
			blobs = append(blobs, id)
		}
	}
	if _, err := os.Stat(a.files); err != nil && len(blobs) == 0 {
		return nil // nothing to write and no directory to clean
	}
	if err := os.MkdirAll(a.files, 0o700); err != nil {
		return fmt.Errorf("files directory: %w", err)
	}
	want := map[string]bool{}
	secrets := map[string]bool{}
	for _, is := range p.Issuers {
		secrets[is.EABMacKey], secrets[is.DNSCredentials] = true, true
	}
	for _, id := range blobs {
		if secrets[id] {
			continue
		}
		want[id+".pem"] = true
		data, err := a.BlobData(ctx, id)
		if err != nil {
			return fmt.Errorf("file %s: %w (upload it again)", id, err)
		}
		path := caddycfg.BlobPath(a.files, id)
		if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, data) {
			continue
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
	}
	entries, _ := os.ReadDir(a.files)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".pem") && !want[e.Name()] {
			os.Remove(filepath.Join(a.files, e.Name()))
		}
	}
	return nil
}

// Redact replaces secret values in a generated config before it is stored
// in history or shown in a diff.
func Redact(cfg []byte, secrets map[string]string) []byte {
	out := cfg
	var vals []string
	for _, v := range secrets {
		var params map[string]string
		if json.Unmarshal([]byte(v), &params) == nil {
			for _, p := range params {
				vals = append(vals, p)
			}
		} else {
			vals = append(vals, v)
		}
	}
	sort.Slice(vals, func(i, j int) bool { return len(vals[i]) > len(vals[j]) })
	for _, v := range vals {
		if len(v) < 4 {
			continue
		}
		enc, _ := json.Marshal(v)
		out = bytes.ReplaceAll(out, enc, []byte(`"[redacted]"`))
	}
	return out
}

// Preview generates the config for d and compares it with the last applied
// version.
func (a *Applier) Preview(ctx context.Context, d model.Desired) (*Preview, error) {
	cfg, err := caddycfg.Build(d)
	if err != nil {
		return nil, err
	}
	cfg = Redact(cfg, d.Secrets)
	p := &Preview{Config: cfg}
	var oldCfg string
	var oldSnap Snapshot
	if last, err := a.st.LastApplied(ctx); err == nil {
		oldCfg = last.Config
		if err := json.Unmarshal([]byte(last.Model), &oldSnap); err != nil {
			a.log.Warn("last applied model is unreadable; the diff starts empty", "version", last.ID, "err", err)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	p.Diff = Diff(oldCfg, string(cfg), 3)
	p.Changed = Changed(p.Diff)
	oldHosts := activeHosts(model.Desired{Settings: oldSnap.Settings, Sites: oldSnap.Sites})
	newHosts := activeHosts(d)
	for h, mode := range newHosts {
		if om, ok := oldHosts[h]; !ok {
			p.AddedHosts = append(p.AddedHosts, h)
			if mode != model.TLSNone {
				p.NewCerts = append(p.NewCerts, h)
			}
		} else if om != mode && mode != model.TLSNone {
			p.NewCerts = append(p.NewCerts, h)
		}
	}
	for h := range oldHosts {
		if _, ok := newHosts[h]; !ok {
			p.RemovedHosts = append(p.RemovedHosts, h)
		}
	}
	sort.Strings(p.AddedHosts)
	sort.Strings(p.RemovedHosts)
	sort.Strings(p.NewCerts)
	return p, nil
}

func activeHosts(d model.Desired) map[string]model.TLSMode {
	out := map[string]model.TLSMode{}
	for _, s := range d.Sites {
		if !s.Enabled {
			continue
		}
		m := s.EffectiveTLS(d.Settings)
		for _, h := range s.Hosts {
			out[h] = m
		}
	}
	return out
}

// Change applies mutate to the current model, pushes the result to Caddy and
// only then calls persist to save the change in the database. If Caddy rejects
// the config, nothing is persisted and the running sites keep working.
func (a *Applier) Change(ctx context.Context, actor Actor, comment string,
	mutate func(*model.Desired) error, persist func(context.Context) error) (int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d, err := a.Desired(ctx)
	if err != nil {
		return 0, err
	}
	if mutate != nil {
		if err := mutate(&d); err != nil {
			return 0, err
		}
		// The change may reference new secret blobs (basic_auth, EAB keys).
		if err := a.LoadSecrets(ctx, &d); err != nil {
			return 0, err
		}
	}
	vid, err := a.push(ctx, actor, comment, d)
	if err != nil {
		return vid, err
	}
	if persist != nil {
		if perr := persist(ctx); perr != nil {
			// Put the previous model back into Caddy.
			prev, err := a.Desired(ctx)
			if err == nil {
				_, err = a.push(ctx, System, "revert after failed save", prev)
			}
			if err != nil {
				return vid, fmt.Errorf("saving change failed: %w; reverting Caddy failed too: %v", perr, err)
			}
			return vid, fmt.Errorf("saving change failed: %w", perr)
		}
	}
	return vid, nil
}

// ApplyCurrent pushes the stored model as-is.
func (a *Applier) ApplyCurrent(ctx context.Context, actor Actor, comment string) (int64, error) {
	return a.Change(ctx, actor, comment, nil, nil)
}

// audit writes an entry and logs a failed write.
func (a *Applier) audit(ctx context.Context, e store.AuditEntry) {
	if err := a.st.Audit(ctx, e); err != nil {
		a.log.Error("audit write failed", "action", e.Action, "err", err)
	}
}

func (a *Applier) push(ctx context.Context, actor Actor, comment string, d model.Desired) (int64, error) {
	cfg, err := caddycfg.Build(d)
	if err != nil {
		return 0, err
	}
	pki := d.PKI
	snap, _ := json.Marshal(Snapshot{Settings: d.Settings, Sites: d.Sites, PKI: &pki, Snippets: d.Snippets})
	stored := Redact(cfg, d.Secrets)
	sum := sha256.Sum256(stored)
	v := store.Version{Username: actor.Username, Comment: comment, Config: string(stored), Model: string(snap),
		SHA256: hex.EncodeToString(sum[:]), Status: "applied"}
	lerr := a.Materialize(ctx, d.PKI, d.Sites...)
	if lerr == nil {
		lerr = a.caddy.LoadRetry(ctx, cfg)
	}
	if lerr != nil {
		v.Status, v.Error = "failed", lerr.Error()
	}
	vid, err := a.st.AddVersion(ctx, v, actor.UserID)
	if err != nil {
		a.log.Error("recording config version failed", "err", err)
	}
	action := "config.apply"
	if lerr != nil {
		action = "config.apply_failed"
	}
	a.audit(ctx, store.AuditEntry{UserID: actor.UserID, Username: actor.Username, IP: actor.IP,
		Action: action, Target: comment, Details: v.Error, VersionID: &vid})
	if lerr != nil {
		a.setStatus(func(s *Status) { s.LastError = lerr.Error() })
		return vid, &ApplyError{Err: lerr}
	}
	a.setStatus(func(s *Status) {
		s.LastApply, s.InSync, s.LastError, s.Reachable = time.Now(), true, "", true
	})
	a.PruneHistory(ctx, d.Settings)
	return vid, nil
}

// PruneHistory applies the retention settings to the stored versions. A
// failure only gets logged: the config itself is applied already.
func (a *Applier) PruneHistory(ctx context.Context, st model.Settings) {
	var before time.Time
	if st.HistoryDays > 0 {
		before = time.Now().AddDate(0, 0, -st.HistoryDays)
	}
	versions, blobs, err := a.st.PruneVersions(ctx, st.HistoryKeep, before)
	if err != nil {
		a.log.Error("pruning config history failed", "err", err)
	}
	if versions > 0 {
		a.log.Info("config history pruned", "versions", versions, "blobs", blobs)
	}
}

// PruneStored applies the saved retention settings now.
func (a *Applier) PruneStored(ctx context.Context) {
	st, err := a.st.Settings(ctx)
	if err != nil {
		a.log.Error("pruning config history failed", "err", err)
		return
	}
	a.PruneHistory(ctx, st)
}

// RunHistoryPruner prunes at start and then every interval, so that the
// limit in days holds on an install where nothing is applied for months.
func (a *Applier) RunHistoryPruner(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		a.PruneStored(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ApplyError wraps a Caddy rejection with a human message.
type ApplyError struct{ Err error }

func (e *ApplyError) Error() string { return HumanError(e.Err) }
func (e *ApplyError) Unwrap() error { return e.Err }

// HumanError makes Caddy's error text readable.
func HumanError(err error) string {
	var api *caddyapi.APIError
	if errors.As(err, &api) {
		msg := api.Message
		msg = strings.TrimPrefix(msg, "loading config: ")
		msg = strings.TrimPrefix(msg, "loading new config: ")
		return "Caddy отклонил конфигурацию / Caddy rejected the config: " + msg
	}
	if strings.Contains(err.Error(), "connect:") || strings.Contains(err.Error(), "no such file") {
		return "Caddy недоступен (admin-сокет) / Caddy admin socket unreachable: " + err.Error()
	}
	return err.Error()
}

// Rollback restores the model saved with version id and applies it.
func (a *Applier) Rollback(ctx context.Context, actor Actor, id int64) (int64, error) {
	v, err := a.st.Version(ctx, id)
	if err != nil {
		return 0, err
	}
	var snap Snapshot
	if err := json.Unmarshal([]byte(v.Model), &snap); err != nil {
		return 0, fmt.Errorf("version %d has no model snapshot: %w", id, err)
	}
	return a.Change(ctx, actor, fmt.Sprintf("rollback to version #%d", id),
		func(d *model.Desired) error {
			d.Settings, d.Sites = snap.Settings, snap.Sites
			if snap.Snippets != nil || snap.PKI != nil {
				d.Snippets = snap.Snippets // versions before stage 4 have none
			}
			if snap.PKI != nil {
				d.PKI = *snap.PKI
			}
			return a.LoadSecrets(ctx, d)
		},
		func(ctx context.Context) error {
			if err := a.st.SaveSettings(ctx, snap.Settings); err != nil {
				return err
			}
			if snap.PKI != nil {
				if err := a.st.SavePKI(ctx, *snap.PKI); err != nil {
					return err
				}
				if err := a.st.SaveSnippets(ctx, snap.Snippets); err != nil {
					return err
				}
			}
			return a.st.ReplaceAllSites(ctx, snap.Sites)
		})
}

// Reconcile compares Caddy's running config with the last applied version
// and re-applies on mismatch (e.g. after Caddy restarted with an old config).
func (a *Applier) Reconcile(ctx context.Context) {
	a.readInfo()
	running, _, err := a.caddy.Config(ctx)
	now := time.Now()
	if err != nil {
		a.setStatus(func(s *Status) { s.Reachable, s.InSync, s.LastCheck, s.LastError = false, false, now, HumanError(err) })
		return
	}
	a.setStatus(func(s *Status) {
		s.Reachable, s.LastCheck = true, now
		if s.UpSince.IsZero() {
			s.UpSince = now
		}
	})
	last, err := a.st.LastApplied(ctx)
	if errors.Is(err, store.ErrNotFound) {
		if _, err := a.ApplyCurrent(ctx, System, "initial config"); err != nil {
			a.log.Error("initial apply failed", "err", err)
		}
		return
	}
	if err != nil {
		a.log.Error("reconcile: reading last version", "err", err)
		return
	}
	// History stores redacted configs, so compare with a fresh build of the
	// stored model (the database only changes after Caddy accepted it).
	a.mu.Lock()
	defer a.mu.Unlock()
	d, err := a.Desired(ctx)
	if err != nil {
		a.log.Error("reconcile: loading model", "err", err)
		return
	}
	want, err := caddycfg.Build(d)
	if err != nil {
		a.setStatus(func(s *Status) { s.InSync, s.LastError = false, err.Error() })
		return
	}
	if SameJSON(running, want) {
		a.setStatus(func(s *Status) { s.InSync = true })
		return
	}
	a.log.Warn("running Caddy config differs from the stored model, re-applying", "version", last.ID)
	a.setStatus(func(s *Status) { s.InSync = false })
	lerr := a.Materialize(ctx, d.PKI, d.Sites...)
	if lerr == nil {
		lerr = a.caddy.LoadRetry(ctx, want)
	}
	detail := fmt.Sprintf("re-applied model of version #%d", last.ID)
	if lerr != nil {
		detail = "resync failed: " + lerr.Error()
	}
	a.audit(ctx, store.AuditEntry{Username: "system", Action: "config.resync", Target: "caddy", Details: detail, VersionID: &last.ID})
	if lerr == nil {
		a.setStatus(func(s *Status) { s.InSync, s.ResyncedAt, s.LastError = true, time.Now(), "" })
	} else {
		a.setStatus(func(s *Status) { s.LastError = HumanError(lerr) })
	}
}

// RunReconciler reconciles at start and then every interval.
func (a *Applier) RunReconciler(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		a.Reconcile(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *Applier) readInfo() {
	if a.infoDir == "" {
		return
	}
	ver, _ := os.ReadFile(filepath.Join(a.infoDir, "version"))
	mods, _ := os.ReadFile(filepath.Join(a.infoDir, "modules"))
	var list []string
	for _, l := range strings.Split(string(mods), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.Contains(l, " modules") && !strings.HasPrefix(l, "Standard") && !strings.HasPrefix(l, "Non-standard") {
			list = append(list, strings.Fields(l)[0])
		}
	}
	version := ""
	if f := strings.Fields(string(ver)); len(f) > 0 {
		version = f[0]
	}
	a.setStatus(func(s *Status) {
		s.Version = version
		s.Modules = list
	})
}

// HasModule reports whether a Caddy module is compiled in (unknown → true).
func (a *Applier) HasModule(name string) bool {
	mods := a.Status().Modules
	if len(mods) == 0 {
		return true
	}
	for _, m := range mods {
		if m == name {
			return true
		}
	}
	return false
}

// SameJSON compares two JSON documents semantically.
func SameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}

// Seal encrypts a small secret with the panel key (TOTP secrets, stored
// credentials).
func (a *Applier) Seal(data []byte) ([]byte, error) {
	if a.box == nil {
		return nil, errors.New("PANEL_SECRET_KEY_FILE is not set: secrets cannot be stored")
	}
	return a.box.Seal(data)
}

// Open decrypts what Seal produced.
func (a *Applier) Open(data []byte) ([]byte, error) {
	if a.box == nil {
		return nil, errors.New("PANEL_SECRET_KEY_FILE is not set")
	}
	return a.box.Open(data)
}
