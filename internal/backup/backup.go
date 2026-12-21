package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/caddy-panel/caddy-panel/internal/apply"
	"github.com/caddy-panel/caddy-panel/internal/store"
)

// MaxSize bounds an uploaded backup.
const MaxSize = 256 << 20

// Manifest describes an archive.
type Manifest struct {
	App           string         `json:"app"`
	Format        int            `json:"format"`
	SchemaVersion int64          `json:"schema_version"`
	Created       time.Time      `json:"created"`
	Tables        map[string]int `json:"tables"`
	CAs           []string       `json:"cas"` // CA keys taken from Caddy's storage
}

// Service makes, lists, schedules and restores backups.
type Service struct {
	st      *store.Store
	ap      *apply.Applier
	dir     string // where backup files are kept
	storage string // Caddy's data dir (…/caddy), read-only
	log     *slog.Logger
	mu      sync.Mutex // one backup or restore at a time
	last    time.Time
	lastErr string
}

// New returns a service; dir may be empty (no files, no schedule).
func New(st *store.Store, ap *apply.Applier, dir, storage string, log *slog.Logger) *Service {
	return &Service{st: st, ap: ap, dir: dir, storage: storage, log: log}
}

// Dir is the backup directory ("" = not configured).
func (s *Service) Dir() string { return s.dir }

// Never exported: sessions are per machine; goose keeps its own table.
var skipTables = map[string]bool{"sessions": true, "goose_db_version": true}

func (s *Service) schemaVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.st.DB().QueryRowContext(ctx, "SELECT COALESCE(MAX(version_id),0) FROM goose_db_version WHERE is_applied").Scan(&v)
	return v, err
}

type column struct{ name, typ string }

func (s *Service) tables(ctx context.Context) (map[string][]column, error) {
	rows, err := s.st.DB().QueryContext(ctx, `SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME, ORDINAL_POSITION`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]column{}
	for rows.Next() {
		var t, c, typ string
		if err := rows.Scan(&t, &c, &typ); err != nil {
			return nil, err
		}
		if !skipTables[t] {
			out[t] = append(out[t], column{c, strings.ToLower(typ)})
		}
	}
	return out, rows.Err()
}

func isTime(typ string) bool {
	return typ == "datetime" || typ == "timestamp" || typ == "date"
}

func isBinary(typ string) bool {
	return strings.Contains(typ, "blob") || strings.Contains(typ, "binary")
}

// A row in a .jsonl file: column → string, {"b64": …} for bytes, or null.
type cell = any

// Create builds an encrypted archive.
func (s *Service) Create(ctx context.Context, password string) ([]byte, Manifest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.create(ctx, password)
}

func (s *Service) create(ctx context.Context, password string) ([]byte, Manifest, error) {
	m := Manifest{App: "berth", Format: 1, Created: time.Now().UTC(), Tables: map[string]int{}}
	var err error
	if m.SchemaVersion, err = s.schemaVersion(ctx); err != nil {
		return nil, m, err
	}
	tables, err := s.tables(ctx)
	if err != nil {
		return nil, m, err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte, mode int64) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), ModTime: m.Created}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	names := make([]string, 0, len(tables))
	for t := range tables {
		names = append(names, t)
	}
	sort.Strings(names)
	// A consistent snapshot of every table.
	tx, err := s.st.DB().BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, m, err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	for _, t := range names {
		data, n, err := s.dumpTable(ctx, tx, t, tables[t])
		if err != nil {
			return nil, m, fmt.Errorf("table %s: %w", t, err)
		}
		m.Tables[t] = n
		if err := add("db/"+t+".jsonl", data, 0o600); err != nil {
			return nil, m, err
		}
	}
	// CA key pairs Caddy generated itself (imported ones are in the blobs).
	if s.storage != "" {
		dirs, _ := filepath.Glob(filepath.Join(s.storage, "pki", "authorities", "*"))
		sort.Strings(dirs)
		for _, d := range dirs {
			id := filepath.Base(d)
			found := false
			for _, f := range []string{"root.crt", "root.key", "intermediate.crt", "intermediate.key"} {
				b, err := os.ReadFile(filepath.Join(d, f))
				if err != nil {
					continue
				}
				found = true
				if err := add("pki/"+id+"/"+f, b, 0o600); err != nil {
					return nil, m, err
				}
			}
			if found {
				m.CAs = append(m.CAs, id)
			}
		}
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	if err := add("manifest.json", mb, 0o644); err != nil {
		return nil, m, err
	}
	if err := tw.Close(); err != nil {
		return nil, m, err
	}
	if err := gz.Close(); err != nil {
		return nil, m, err
	}
	out, err := seal(buf.Bytes(), password)
	return out, m, err
}

func (s *Service) dumpTable(ctx context.Context, tx *sql.Tx, t string, cols []column) ([]byte, int, error) {
	q := make([]string, len(cols))
	for i, c := range cols {
		q[i] = "`" + c.name + "`"
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+strings.Join(q, ", ")+" FROM `"+t+"`") //nolint:gosec // G202: names come from information_schema
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out bytes.Buffer
	n := 0
	vals := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return nil, 0, err
		}
		row := map[string]cell{}
		for i, c := range cols {
			switch {
			case vals[i] == nil:
				row[c.name] = nil
			case isBinary(c.typ):
				row[c.name] = map[string]string{"b64": base64.StdEncoding.EncodeToString(vals[i])}
			default:
				row[c.name] = string(vals[i])
			}
		}
		if err := s.exportSecrets(t, row); err != nil {
			return nil, 0, err
		}
		b, _ := json.Marshal(row)
		out.Write(b)
		out.WriteByte('\n')
		n++
	}
	return out.Bytes(), n, rows.Err()
}

func cellBytes(v cell) ([]byte, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		if ms, ok := v.(map[string]string); ok {
			b, err := base64.StdEncoding.DecodeString(ms["b64"])
			return b, err == nil
		}
		return nil, false
	}
	s, _ := m["b64"].(string)
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil
}

func bytesCell(b []byte) cell { return map[string]string{"b64": base64.StdEncoding.EncodeToString(b)} }

// exportSecrets replaces values sealed with this panel's key by their
// plaintext: the archive is encrypted with the backup password instead, and
// the target machine has another key.
func (s *Service) exportSecrets(table string, row map[string]cell) error {
	field := ""
	switch table {
	case "blobs":
		if row["encrypted"] == "1" {
			field = "data"
		}
	case "users":
		if row["totp_secret"] != nil {
			field = "totp_secret"
		}
	}
	if field == "" {
		return nil
	}
	sealed, ok := cellBytes(row[field])
	if !ok || len(sealed) == 0 {
		return nil
	}
	plain, err := s.ap.Open(sealed)
	if err != nil {
		return fmt.Errorf("%s.%s: cannot decrypt with this panel's key: %w", table, field, err)
	}
	row[field] = bytesCell(plain)
	row["_plain"] = field
	return nil
}

func (s *Service) importSecrets(row map[string]cell) error {
	field, _ := row["_plain"].(string)
	delete(row, "_plain")
	if field == "" {
		return nil
	}
	plain, ok := cellBytes(row[field])
	if !ok {
		return errors.New("damaged secret in backup")
	}
	sealed, err := s.ap.Seal(plain)
	if err != nil {
		return err
	}
	row[field] = bytesCell(sealed)
	return nil
}

// Inspect opens an archive and returns its manifest without restoring.
func Inspect(data []byte, password string) (Manifest, error) {
	files, err := unpack(data, password)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil || m.App != "berth" {
		return m, errors.New("backup has no valid manifest")
	}
	return m, nil
}

var safeName = regexp.MustCompile(`^(manifest\.json|db/[a-z0-9_]+\.jsonl|pki/[A-Za-z0-9_.-]+/(root|intermediate)\.(crt|key))$`)

func unpack(data []byte, password string) (map[string][]byte, error) {
	plain, _, err := open(data, password)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		name := path.Clean(h.Name)
		if h.Typeflag != tar.TypeReg || !safeName.MatchString(name) {
			return nil, fmt.Errorf("unexpected entry %q in backup", h.Name)
		}
		b, err := readAll(tr, MaxSize)
		if err != nil {
			return nil, err
		}
		files[name] = b
	}
	return files, nil
}

// Restore replaces the panel's data with the archive's and applies the
// config. CA keys Caddy had generated on the old machine become imported
// keys here, so the same root keeps signing and clients need nothing new.
// Every session ends: people sign in again with the restored accounts.
func (s *Service) Restore(ctx context.Context, data []byte, password string, actor apply.Actor) (Manifest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := unpack(data, password)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil || m.App != "berth" {
		return m, errors.New("backup has no valid manifest")
	}
	cur, err := s.schemaVersion(ctx)
	if err != nil {
		return m, err
	}
	if m.SchemaVersion > cur {
		return m, fmt.Errorf("the backup comes from a newer Berth (schema %d, this one has %d): update Berth first", m.SchemaVersion, cur)
	}
	tables, err := s.tables(ctx)
	if err != nil {
		return m, err
	}
	// Decode everything before touching the database.
	type rowset struct {
		table string
		rows  []map[string]cell
	}
	var sets []rowset
	for name, b := range files {
		t, ok := strings.CutPrefix(name, "db/")
		if !ok {
			continue
		}
		t = strings.TrimSuffix(t, ".jsonl")
		cols, known := tables[t]
		if !known {
			return m, fmt.Errorf("the backup has table %q, which this Berth does not know", t)
		}
		colset := map[string]bool{}
		for _, c := range cols {
			colset[c.name] = true
		}
		types := map[string]string{}
		for _, c := range cols {
			types[c.name] = c.typ
		}
		rs := rowset{table: t}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 1<<20), 64<<20)
		for sc.Scan() {
			var row map[string]cell
			if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
				return m, fmt.Errorf("table %s: %w", t, err)
			}
			if err := s.importSecrets(row); err != nil {
				return m, fmt.Errorf("table %s: %w", t, err)
			}
			for k, v := range row {
				if !colset[k] {
					return m, fmt.Errorf("table %s: unknown column %q", t, k)
				}
				// The driver renders DATETIME as RFC 3339; MariaDB wants a time value.
				if str, ok := v.(string); ok && isTime(types[k]) {
					if tm, err := time.Parse(time.RFC3339Nano, str); err == nil {
						row[k] = tm
					}
				}
			}
			rs.rows = append(rs.rows, row)
		}
		if err := sc.Err(); err != nil {
			return m, err
		}
		sets = append(sets, rs)
	}
	// How this machine reaches Caddy is not part of the backup.
	local, err := s.st.Settings(ctx)
	if err != nil {
		return m, err
	}
	// FOREIGN_KEY_CHECKS is a session variable: a rollback does not reset it.
	// The restore therefore runs on one dedicated connection, which gets the
	// checks switched back on however the restore ends — or is thrown away
	// if that fails — so it never returns to the pool with checks off (later
	// deletes on it would not cascade).
	conn, err := s.st.DB().Conn(ctx)
	if err != nil {
		return m, err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		_ = conn.Close()
		return m, err
	}
	defer func() {
		_ = tx.Rollback() // no-op after Commit
		if _, err := conn.ExecContext(context.WithoutCancel(ctx), "SET FOREIGN_KEY_CHECKS = 1"); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
	}()
	if _, err := tx.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS = 0"); err != nil {
		return m, err
	}
	for t := range tables {
		if _, err := tx.ExecContext(ctx, "DELETE FROM `"+t+"`"); err != nil { //nolint:gosec // G202: names come from information_schema
			return m, fmt.Errorf("clear %s: %w", t, err)
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions"); err != nil {
		return m, err
	}
	for _, rs := range sets {
		for _, row := range rs.rows {
			cols := make([]string, 0, len(row))
			for k := range row {
				cols = append(cols, k)
			}
			sort.Strings(cols)
			args := make([]any, len(cols))
			q := make([]string, len(cols))
			for i, c := range cols {
				q[i] = "`" + c + "`"
				switch v := row[c].(type) {
				case nil:
					args[i] = nil
				case string:
					args[i] = v
				case time.Time:
					args[i] = v
				default:
					b, ok := cellBytes(v)
					if !ok {
						return m, fmt.Errorf("table %s: bad value in %s", rs.table, c)
					}
					args[i] = b
				}
			}
			ph := strings.TrimSuffix(strings.Repeat("?, ", len(cols)), ", ")
			// Table and column names were checked against information_schema above.
			if _, err := tx.ExecContext(ctx, "INSERT INTO `"+rs.table+"` ("+strings.Join(q, ", ")+") VALUES ("+ph+")", args...); err != nil { //nolint:gosec // G202
				return m, fmt.Errorf("restore %s: %w", rs.table, err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS = 1"); err != nil {
		return m, err
	}
	if err := tx.Commit(); err != nil {
		return m, err
	}
	if restored, err := s.st.Settings(ctx); err == nil && restored.AdminListen != local.AdminListen {
		restored.AdminListen = local.AdminListen
		if err := s.st.SaveSettings(ctx, restored); err != nil {
			return m, err
		}
	}
	if err := s.adoptCAs(ctx, files); err != nil {
		return m, fmt.Errorf("data restored, but the CA keys could not be imported: %w", err)
	}
	if _, err := s.ap.ApplyCurrent(ctx, actor, "restore backup from "+m.Created.Format("2006-01-02 15:04")); err != nil {
		return m, fmt.Errorf("data restored, but Caddy refused the config: %s", apply.HumanError(err))
	}
	return m, nil
}

// adoptCAs turns CA keys from the archive into imported key pairs of the
// matching CA (unless the CA already uses imported keys).
func (s *Service) adoptCAs(ctx context.Context, files map[string][]byte) error {
	p, err := s.st.PKI(ctx)
	if err != nil {
		return err
	}
	changed := false
	for i := range p.CAs {
		ca := &p.CAs[i]
		dir := "pki/" + ca.ID + "/"
		rootCrt, rootKey := files[dir+"root.crt"], files[dir+"root.key"]
		if ca.RootCert != "" || rootCrt == nil || rootKey == nil {
			continue
		}
		put := func(kind, name string, b []byte) (string, error) { return s.ap.PutBlob(ctx, kind, name, b) }
		if ca.RootCert, err = put("cert", ca.ID+" root.crt", rootCrt); err != nil {
			return err
		}
		if ca.RootKey, err = put("key", ca.ID+" root.key", rootKey); err != nil {
			return err
		}
		if ic, ik := files[dir+"intermediate.crt"], files[dir+"intermediate.key"]; ic != nil && ik != nil {
			if ca.IntermediateCert, err = put("cert", ca.ID+" intermediate.crt", ic); err != nil {
				return err
			}
			if ca.IntermediateKey, err = put("key", ca.ID+" intermediate.key", ik); err != nil {
				return err
			}
		}
		changed = true
	}
	if !changed {
		return nil
	}
	return s.st.SavePKI(ctx, p)
}

// ---------- files and schedule ----------

// File is a backup on disk.
type File struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Created time.Time `json:"created"`
}

var fileRe = regexp.MustCompile(`^berth-[0-9]{8}-[0-9]{6}(-[a-z]+)?\` + Ext + `$`)

// ValidName reports whether name is a backup file name (no paths).
func ValidName(name string) bool { return fileRe.MatchString(name) }

// Files lists backups, newest first.
func (s *Service) Files() ([]File, error) {
	if s.dir == "" {
		return nil, nil
	}
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []File
	for _, e := range ents {
		if !ValidName(e.Name()) {
			continue
		}
		if info, err := e.Info(); err == nil {
			out = append(out, File{Name: e.Name(), Size: info.Size(), Created: info.ModTime()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// Path returns the full path of a backup file.
func (s *Service) Path(name string) (string, error) {
	if s.dir == "" || !ValidName(name) {
		return "", errors.New("invalid backup name")
	}
	return filepath.Join(s.dir, name), nil
}

// WriteFile creates a backup in the directory; tag marks scheduled ones.
func (s *Service) WriteFile(ctx context.Context, password, tag string) (File, error) {
	if s.dir == "" {
		return File{}, errors.New("no backup directory configured (PANEL_BACKUP_DIR)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, m, err := s.create(ctx, password)
	if err != nil {
		return File{}, err
	}
	name := "berth-" + m.Created.Format("20060102-150405")
	if tag != "" {
		name += "-" + tag
	}
	name += Ext
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return File{}, err
	}
	tmp := filepath.Join(s.dir, "."+name+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return File{}, err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		return File{}, err
	}
	return File{Name: name, Size: int64(len(data)), Created: m.Created}, nil
}

// Prune keeps the newest keep scheduled backups (manual ones stay).
func (s *Service) Prune(keep int) {
	files, _ := s.Files()
	n := 0
	for _, f := range files {
		if !strings.Contains(f.Name, "-auto") {
			continue
		}
		n++
		if keep > 0 && n > keep {
			os.Remove(filepath.Join(s.dir, f.Name))
		}
	}
}

// Last is the time and error of the last scheduled run.
func (s *Service) Last() (time.Time, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last, s.lastErr
}

// RunScheduled makes one scheduled backup if it is due.
func (s *Service) RunScheduled(ctx context.Context, now time.Time) {
	c, err := s.st.Backup(ctx)
	if err != nil || !c.Enabled || s.dir == "" || c.Password == "" {
		return
	}
	interval := time.Duration(max(c.IntervalHours, 1)) * time.Hour
	files, _ := s.Files()
	for _, f := range files {
		if strings.Contains(f.Name, "-auto") {
			if now.Sub(f.Created) < interval {
				return
			}
			break
		}
	}
	pw, err := s.ap.BlobData(ctx, c.Password)
	if err == nil {
		_, err = s.WriteFile(ctx, string(pw), "auto")
	}
	s.mu.Lock()
	s.last, s.lastErr = now, ""
	if err != nil {
		s.lastErr = err.Error()
	}
	s.mu.Unlock()
	if err != nil {
		s.log.Error("scheduled backup failed", "err", err)
		return
	}
	s.Prune(c.Keep)
	s.log.Info("scheduled backup written")
}

// Run checks the schedule every ten minutes.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	s.RunScheduled(ctx, time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.RunScheduled(ctx, now)
		}
	}
}
