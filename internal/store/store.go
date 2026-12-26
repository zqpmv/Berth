// Package store is the repository layer over MariaDB. Nothing else in the
// panel talks SQL.
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/pressly/goose/v3"

	"github.com/zqpmv/Berth/internal/model"
)

//go:embed migrations/*.sql
var migrations embed.FS

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ErrHostTaken is returned when a host already belongs to another site.
type ErrHostTaken struct{ Host string }

func (e *ErrHostTaken) Error() string {
	return fmt.Sprintf("host %s is already used by another site", e.Host)
}

// Store wraps the database.
type Store struct{ db *sql.DB }

// Open connects, waits for MariaDB and runs migrations.
func Open(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	if cfg.Params == nil {
		cfg.Params = map[string]string{}
	}
	cfg.Params["charset"] = "utf8mb4"
	// All DATETIME values (including CURRENT_TIMESTAMP defaults) are UTC.
	cfg.Params["time_zone"] = "'+00:00'"
	cfg.Collation = "utf8mb4_unicode_ci"
	cfg.MultiStatements = true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(10)
	db.SetConnMaxLifetime(5 * time.Minute)
	deadline := time.Now().Add(60 * time.Second)
	for {
		if err = db.PingContext(ctx); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("database not reachable: %w", err)
		}
		time.Sleep(time.Second)
	}
	goose.SetBaseFS(migrations)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("mysql"); err != nil {
		return nil, err
	}
	if err := goose.UpContext(ctx, db, "migrations"); err != nil {
		return nil, fmt.Errorf("migrations: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the pool.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the pool for health checks.
func (s *Store) DB() *sql.DB { return s.db }

// ---------- users ----------

// User is a panel account.
type User struct {
	ID            int64
	Username      string
	PasswordHash  string // "" for accounts that only sign in through OIDC
	Role          string
	Disabled      bool
	TOTPSecret    []byte // sealed with the panel key
	TOTPEnabled   bool
	RecoveryCodes []string // sha256 hashes of unused recovery codes
	OIDCIssuer    string
	OIDCSubject   string
	LastLogin     *time.Time
	CreatedAt     time.Time
}

const userCols = "id, username, password_hash, role, disabled, totp_secret, totp_enabled, COALESCE(recovery_codes,''), oidc_issuer, oidc_subject, last_login, created_at"

// CountUsers returns the number of users (0 → first-run wizard).
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}

// CountAdmins returns the number of enabled admins.
func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE role = 'admin' AND NOT disabled").Scan(&n)
	return n, err
}

// CreateFirstAdmin creates the first admin atomically: it fails if any user
// already exists, so the setup wizard cannot be replayed.
func (s *Store) CreateFirstAdmin(ctx context.Context, username, hash string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users FOR UPDATE").Scan(&n); err != nil {
		return 0, err
	}
	if n > 0 {
		return 0, errors.New("setup already completed")
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')", username, hash)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, tx.Commit()
}

// ErrUserExists is returned when a username is taken.
var ErrUserExists = errors.New("user already exists")

// CreateUser adds an account.
func (s *Store) CreateUser(ctx context.Context, u *User) error {
	res, err := s.db.ExecContext(ctx, "INSERT INTO users (username, password_hash, role, oidc_issuer, oidc_subject) VALUES (?, ?, ?, ?, ?)",
		u.Username, u.PasswordHash, u.Role, u.OIDCIssuer, u.OIDCSubject)
	if err != nil {
		var me *mysql.MySQLError
		if errors.As(err, &me) && me.Number == 1062 {
			return ErrUserExists
		}
		return err
	}
	u.ID, _ = res.LastInsertId()
	return nil
}

// UpdateUser saves role, state, password, 2FA and the OIDC link.
func (s *Store) UpdateUser(ctx context.Context, u *User) error {
	codes := ""
	if len(u.RecoveryCodes) > 0 {
		b, _ := json.Marshal(u.RecoveryCodes)
		codes = string(b)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ?, role = ?, disabled = ?, totp_secret = ?, totp_enabled = ?,
		recovery_codes = NULLIF(?, ''), oidc_issuer = ?, oidc_subject = ? WHERE id = ?`,
		u.PasswordHash, u.Role, u.Disabled, u.TOTPSecret, u.TOTPEnabled, codes, u.OIDCIssuer, u.OIDCSubject, u.ID)
	return err
}

// TouchLogin records a successful sign-in.
func (s *Store) TouchLogin(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "UPDATE users SET last_login = ? WHERE id = ?", time.Now().UTC(), id)
	return err
}

// DeleteUser removes an account (sessions and tokens cascade).
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM users WHERE id = ?", id)
	return err
}

// Users lists all accounts.
func (s *Store) Users(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+userCols+" FROM users ORDER BY username")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUserRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// UserByName finds a user by name.
func (s *Store) UserByName(ctx context.Context, username string) (*User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE username = ?", username))
}

// UserByID finds a user by id.
func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE id = ?", id))
}

// UserByOIDC finds the account linked to an OIDC identity.
func (s *Store) UserByOIDC(ctx context.Context, issuer, subject string) (*User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx, "SELECT "+userCols+" FROM users WHERE oidc_issuer = ? AND oidc_subject = ?", issuer, subject))
}

type scanner interface{ Scan(...any) error }

func scanUserRow(row scanner) (*User, error) {
	var u User
	var codes string
	var last sql.NullTime
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.TOTPSecret, &u.TOTPEnabled, &codes,
		&u.OIDCIssuer, &u.OIDCSubject, &last, &u.CreatedAt); err != nil {
		return nil, err
	}
	if codes != "" {
		if err := json.Unmarshal([]byte(codes), &u.RecoveryCodes); err != nil {
			return nil, fmt.Errorf("user %d recovery codes: %w", u.ID, err)
		}
	}
	if last.Valid {
		u.LastLogin = &last.Time
	}
	return &u, nil
}

func (s *Store) scanUser(row *sql.Row) (*User, error) {
	u, err := scanUserRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

// ---------- API tokens ----------

// APIToken is a bearer token for the REST API. Its role never exceeds the
// owner's current role.
type APIToken struct {
	ID         int64
	UserID     int64
	Username   string
	Name       string
	Hash       string
	Prefix     string
	Role       string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	ExpiresAt  *time.Time
}

// CreateToken stores a token (only its hash).
func (s *Store) CreateToken(ctx context.Context, t *APIToken) error {
	var exp any
	if t.ExpiresAt != nil {
		exp = t.ExpiresAt.UTC()
	}
	res, err := s.db.ExecContext(ctx, "INSERT INTO api_tokens (user_id, name, token_hash, prefix, role, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
		t.UserID, t.Name, t.Hash, t.Prefix, t.Role, exp)
	if err != nil {
		return err
	}
	t.ID, _ = res.LastInsertId()
	return nil
}

const tokenCols = "t.id, t.user_id, u.username, t.name, t.token_hash, t.prefix, t.role, t.created_at, t.last_used_at, t.expires_at" //nolint:gosec // G101: column names, not a credential

func scanToken(row scanner) (*APIToken, error) {
	var t APIToken
	var used, exp sql.NullTime
	if err := row.Scan(&t.ID, &t.UserID, &t.Username, &t.Name, &t.Hash, &t.Prefix, &t.Role, &t.CreatedAt, &used, &exp); err != nil {
		return nil, err
	}
	if used.Valid {
		t.LastUsedAt = &used.Time
	}
	if exp.Valid {
		t.ExpiresAt = &exp.Time
	}
	return &t, nil
}

// TokenByHash returns a non-expired token.
func (s *Store) TokenByHash(ctx context.Context, hash string) (*APIToken, error) {
	t, err := scanToken(s.db.QueryRowContext(ctx, "SELECT "+tokenCols+" FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ? AND (t.expires_at IS NULL OR t.expires_at > ?)",
		hash, time.Now().UTC()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

// Tokens lists tokens, of one user or (userID 0) of everyone.
func (s *Store) Tokens(ctx context.Context, userID int64) ([]APIToken, error) {
	q := "SELECT " + tokenCols + " FROM api_tokens t JOIN users u ON u.id = t.user_id"
	var args []any
	if userID != 0 {
		q += " WHERE t.user_id = ?"
		args = append(args, userID)
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY t.id DESC", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// TouchToken records the last use, at most once a minute.
func (s *Store) TouchToken(ctx context.Context, id int64) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, "UPDATE api_tokens SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)", now, id, now.Add(-time.Minute))
	return err
}

// DeleteToken revokes a token; userID 0 lets an admin revoke anyone's.
func (s *Store) DeleteToken(ctx context.Context, id, userID int64) error {
	q, args := "DELETE FROM api_tokens WHERE id = ?", []any{id}
	if userID != 0 {
		q += " AND user_id = ?"
		args = append(args, userID)
	}
	_, err := s.db.ExecContext(ctx, q, args...)
	return err
}

// UserSessions lists a user's active sessions.
func (s *Store) UserSessions(ctx context.Context, userID int64) ([]SessionInfo, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, ip, user_agent, created_at, expires_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC",
		userID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionInfo
	for rows.Next() {
		var x SessionInfo
		if err := rows.Scan(&x.ID, &x.IP, &x.UserAgent, &x.CreatedAt, &x.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// SessionInfo describes a signed-in browser.
type SessionInfo struct {
	ID, IP, UserAgent    string
	CreatedAt, ExpiresAt time.Time
}

// ---------- sessions ----------

// Session is a logged-in browser.
type Session struct {
	ID        string
	UserID    int64
	CSRFToken string
	ExpiresAt time.Time
}

// CreateSession stores a session (id = sha256 of the cookie token).
func (s *Store) CreateSession(ctx context.Context, sess Session, ip, ua string) error {
	if len(ua) > 255 {
		ua = ua[:255]
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO sessions (id, user_id, csrf_token, ip, user_agent, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
		sess.ID, sess.UserID, sess.CSRFToken, ip, ua, sess.ExpiresAt.UTC())
	return err
}

// SessionByID returns a non-expired session.
func (s *Store) SessionByID(ctx context.Context, id string) (*Session, error) {
	var x Session
	err := s.db.QueryRowContext(ctx, "SELECT id, user_id, csrf_token, expires_at FROM sessions WHERE id = ? AND expires_at > ?", id, time.Now().UTC()).
		Scan(&x.ID, &x.UserID, &x.CSRFToken, &x.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &x, err
}

// DeleteSession logs out one session.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE id = ?", id)
	return err
}

// DeleteUserSessions logs a user out everywhere.
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID)
	return err
}

// DeleteUserSessionsExcept signs a user out everywhere but one session.
func (s *Store) DeleteUserSessionsExcept(ctx context.Context, userID int64, keep string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ? AND id <> ?", userID, keep)
	return err
}

// DeleteUserSession ends one session of a user.
func (s *Store) DeleteUserSession(ctx context.Context, userID int64, id string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ? AND id = ?", userID, id)
	return err
}

// PurgeExpiredSessions removes old sessions.
func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at < ?", time.Now().UTC())
	return err
}

// ---------- settings ----------

const settingsKey = "global"

// Settings returns global settings (defaults if never saved).
func (s *Store) Settings(ctx context.Context) (model.Settings, error) {
	st := model.DefaultSettings()
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT v FROM settings WHERE k = ?", settingsKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal([]byte(raw), &st)
}

// SaveSettings stores global settings.
func (s *Store) SaveSettings(ctx context.Context, st model.Settings) error {
	b, _ := json.Marshal(st)
	_, err := s.db.ExecContext(ctx, "INSERT INTO settings (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)", settingsKey, string(b))
	return err
}

const pkiKey = "pki"

// PKI returns the certificate model (local CA only if never saved).
func (s *Store) PKI(ctx context.Context) (model.PKI, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT v FROM settings WHERE k = ?", pkiKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		st, err := s.Settings(ctx)
		if err != nil {
			return model.PKI{}, err
		}
		return model.DefaultPKI(st.CAName), nil
	}
	if err != nil {
		return model.PKI{}, err
	}
	var p model.PKI
	return p, json.Unmarshal([]byte(raw), &p)
}

// SavePKI stores the certificate model.
func (s *Store) SavePKI(ctx context.Context, p model.PKI) error {
	b, _ := json.Marshal(p)
	_, err := s.db.ExecContext(ctx, "INSERT INTO settings (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)", pkiKey, string(b))
	return err
}

const snippetsKey = "snippets"

// Snippets returns the reusable Caddyfile fragments, sorted by ID.
func (s *Store) Snippets(ctx context.Context) ([]model.Snippet, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT v FROM settings WHERE k = ?", snippetsKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []model.Snippet
	return out, json.Unmarshal([]byte(raw), &out)
}

// SaveSnippets stores the whole snippet list.
func (s *Store) SaveSnippets(ctx context.Context, list []model.Snippet) error {
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	b, _ := json.Marshal(list)
	_, err := s.db.ExecContext(ctx, "INSERT INTO settings (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)", snippetsKey, string(b))
	return err
}

// ---------- blobs ----------

// Blob is an uploaded file or credential. Data is ciphertext when Encrypted.
type Blob struct {
	ID        string
	Kind      string // cert | key | secret
	Name      string
	Encrypted bool
	Data      []byte
	SHA256    string
	CreatedAt time.Time
}

// PutBlob stores a new blob and returns its ID.
func (s *Store) PutBlob(ctx context.Context, b Blob) (string, error) {
	if b.ID == "" {
		b.ID = uuid.NewString()
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO blobs (id, kind, name, encrypted, data, sha256) VALUES (?, ?, ?, ?, ?, ?)",
		b.ID, b.Kind, truncate(b.Name, 255), b.Encrypted, b.Data, b.SHA256)
	return b.ID, err
}

// Blob returns one blob.
func (s *Store) Blob(ctx context.Context, id string) (*Blob, error) {
	var b Blob
	err := s.db.QueryRowContext(ctx, "SELECT id, kind, name, encrypted, data, sha256, created_at FROM blobs WHERE id = ?", id).
		Scan(&b.ID, &b.Kind, &b.Name, &b.Encrypted, &b.Data, &b.SHA256, &b.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &b, err
}

// DeleteBlobs removes blobs that are no longer referenced.
func (s *Store) DeleteBlobs(ctx context.Context, ids ...string) error {
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, err := s.db.ExecContext(ctx, "DELETE FROM blobs WHERE id = ?", id); err != nil {
			return err
		}
	}
	return nil
}

// DeleteUnusedBlobs removes the blobs that no stored config version refers
// to. A version's model snapshot names its certificates, keys and
// credentials by blob ID; deleting one of them would make a rollback to that
// version fail, so those blobs stay until the version itself is gone.
func (s *Store) DeleteUnusedBlobs(ctx context.Context, ids ...string) error {
	for _, id := range ids {
		if id == "" {
			continue
		}
		var used bool
		// Blob IDs are UUIDs: a substring match cannot hit anything else.
		err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM config_versions WHERE INSTR(model, ?) > 0)", id).Scan(&used)
		if err != nil {
			return err
		}
		if used {
			continue
		}
		if err := s.DeleteBlobs(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// BlobIDs lists all blob IDs (for garbage collection).
func (s *Store) BlobIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM blobs")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ---------- base domains ----------

// BaseDomains lists base domains, default first.
func (s *Store) BaseDomains(ctx context.Context) ([]model.BaseDomain, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, domain, default_tls, is_default FROM base_domains ORDER BY is_default DESC, domain")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.BaseDomain
	for rows.Next() {
		var b model.BaseDomain
		var tls string
		if err := rows.Scan(&b.ID, &b.Domain, &tls, &b.IsDefault); err != nil {
			return nil, err
		}
		b.DefaultTLS = model.TLSMode(tls)
		out = append(out, b)
	}
	return out, rows.Err()
}

// AddBaseDomain inserts a base domain; the first one becomes default.
func (s *Store) AddBaseDomain(ctx context.Context, b model.BaseDomain) error {
	if err := model.ValidHost(b.Domain); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM base_domains").Scan(&n); err != nil {
		return err
	}
	if b.IsDefault || n == 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE base_domains SET is_default = FALSE"); err != nil {
			return err
		}
		b.IsDefault = true
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO base_domains (domain, default_tls, is_default) VALUES (?, ?, ?)",
		strings.ToLower(b.Domain), string(b.DefaultTLS), b.IsDefault); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteBaseDomain removes a base domain.
func (s *Store) DeleteBaseDomain(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM base_domains WHERE id = ?", id)
	return err
}

// ---------- sites ----------

const siteCols = "id, name, enabled, tls_mode, ca_id, issuer_id, cert_id, fallback_internal, lan_only, maintenance, container_name, from_labels, upstreams, options, created_at, updated_at"

// Sites returns all sites with their hosts.
func (s *Store) Sites(ctx context.Context) ([]model.Site, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+siteCols+" FROM sites ORDER BY name, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Site
	idx := map[string]int{}
	for rows.Next() {
		st, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		idx[st.ID] = len(out)
		out = append(out, *st)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	hr, err := s.db.QueryContext(ctx, "SELECT host, site_id FROM site_hosts ORDER BY site_id, pos")
	if err != nil {
		return nil, err
	}
	defer hr.Close()
	for hr.Next() {
		var h, id string
		if err := hr.Scan(&h, &id); err != nil {
			return nil, err
		}
		if i, ok := idx[id]; ok {
			out[i].Hosts = append(out[i].Hosts, h)
		}
	}
	return out, hr.Err()
}

// Site returns one site.
func (s *Store) Site(ctx context.Context, id string) (*model.Site, error) {
	st, err := scanSite(s.db.QueryRowContext(ctx, "SELECT "+siteCols+" FROM sites WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT host FROM site_hosts WHERE site_id = ? ORDER BY pos", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		st.Hosts = append(st.Hosts, h)
	}
	return st, rows.Err()
}

func scanSite(r scanner) (*model.Site, error) {
	var st model.Site
	var tls, ups, opts string
	if err := r.Scan(&st.ID, &st.Name, &st.Enabled, &tls, &st.CAID, &st.IssuerID, &st.CertID, &st.FallbackInternal, &st.LANOnly, &st.MaintenancePage,
		&st.ContainerName, &st.FromLabels, &ups, &opts, &st.CreatedAt, &st.UpdatedAt); err != nil {
		return nil, err
	}
	st.TLSMode = model.TLSMode(tls)
	if err := json.Unmarshal([]byte(ups), &st.Upstreams); err != nil {
		return nil, err
	}
	if opts != "" {
		if err := json.Unmarshal([]byte(opts), &st.Opts); err != nil {
			return nil, fmt.Errorf("site %s options: %w", st.ID, err)
		}
	}
	return &st, nil
}

// HostOwner returns the site ID that owns host, or "".
func (s *Store) HostOwner(ctx context.Context, host string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, "SELECT site_id FROM site_hosts WHERE host = ?", strings.ToLower(host)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// SaveSite inserts or updates a site and its hosts in one transaction.
func (s *Store) SaveSite(ctx context.Context, st *model.Site) error {
	for i := range st.Hosts {
		st.Hosts[i] = strings.ToLower(strings.TrimSpace(st.Hosts[i]))
	}
	if err := st.Validate(); err != nil {
		return err
	}
	if st.ID == "" {
		st.ID = uuid.NewString()
	}
	ups, _ := json.Marshal(st.Upstreams)
	opts, _ := json.Marshal(st.Opts)
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	_, err = tx.ExecContext(ctx, `INSERT INTO sites (`+siteCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE name=VALUES(name), enabled=VALUES(enabled), tls_mode=VALUES(tls_mode),
		ca_id=VALUES(ca_id), issuer_id=VALUES(issuer_id), cert_id=VALUES(cert_id), fallback_internal=VALUES(fallback_internal),
		lan_only=VALUES(lan_only), maintenance=VALUES(maintenance), container_name=VALUES(container_name),
		from_labels=VALUES(from_labels), upstreams=VALUES(upstreams), options=VALUES(options), updated_at=VALUES(updated_at)`,
		st.ID, st.Name, st.Enabled, string(st.TLSMode), st.CAID, st.IssuerID, st.CertID, st.FallbackInternal,
		st.LANOnly, st.MaintenancePage, st.ContainerName, st.FromLabels, string(ups), string(opts), now, now)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM site_hosts WHERE site_id = ?", st.ID); err != nil {
		return err
	}
	for i, h := range st.Hosts {
		if _, err := tx.ExecContext(ctx, "INSERT INTO site_hosts (host, site_id, pos) VALUES (?, ?, ?)", h, st.ID, i); err != nil {
			var me *mysql.MySQLError
			if errors.As(err, &me) && me.Number == 1062 {
				return &ErrHostTaken{Host: h}
			}
			return err
		}
	}
	return tx.Commit()
}

// ReplaceAllSites swaps the whole site list (used by rollback) atomically.
func (s *Store) ReplaceAllSites(ctx context.Context, sites []model.Site) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	if _, err := tx.ExecContext(ctx, "DELETE FROM sites"); err != nil {
		return err
	}
	for _, st := range sites {
		ups, _ := json.Marshal(st.Upstreams)
		opts, _ := json.Marshal(st.Opts)
		if _, err := tx.ExecContext(ctx, `INSERT INTO sites (`+siteCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			st.ID, st.Name, st.Enabled, string(st.TLSMode), st.CAID, st.IssuerID, st.CertID, st.FallbackInternal,
			st.LANOnly, st.MaintenancePage, st.ContainerName,
			st.FromLabels, string(ups), string(opts), st.CreatedAt.UTC(), time.Now().UTC()); err != nil {
			return err
		}
		for i, h := range st.Hosts {
			if _, err := tx.ExecContext(ctx, "INSERT INTO site_hosts (host, site_id, pos) VALUES (?, ?, ?)", h, st.ID, i); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// SetSiteEnabled toggles a site without deleting it.
func (s *Store) SetSiteEnabled(ctx context.Context, id string, on bool) error {
	_, err := s.db.ExecContext(ctx, "UPDATE sites SET enabled = ?, updated_at = ? WHERE id = ?", on, time.Now().UTC(), id)
	return err
}

// DeleteSite removes a site (hosts cascade).
func (s *Store) DeleteSite(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sites WHERE id = ?", id)
	return err
}

// ---------- config versions ----------

// Version is one generated config.
type Version struct {
	ID        int64
	CreatedAt time.Time
	Username  string
	Comment   string
	Config    string
	Model     string // JSON snapshot of the desired model (for rollback)
	SHA256    string
	Status    string
	Error     string
}

// AddVersion records a config (applied or failed).
func (s *Store) AddVersion(ctx context.Context, v Version, userID *int64) (int64, error) {
	var errStr any
	if v.Error != "" {
		errStr = v.Error
	}
	res, err := s.db.ExecContext(ctx, "INSERT INTO config_versions (user_id, username, comment, config, model, sha256, status, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		userID, v.Username, truncate(v.Comment, 512), v.Config, v.Model, v.SHA256, v.Status, errStr)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// LastApplied returns the latest successfully applied version.
func (s *Store) LastApplied(ctx context.Context) (*Version, error) {
	return s.scanVersion(s.db.QueryRowContext(ctx, "SELECT id, created_at, username, comment, config, model, sha256, status, COALESCE(error,'') FROM config_versions WHERE status='applied' ORDER BY id DESC LIMIT 1"))
}

// Version returns one version.
func (s *Store) Version(ctx context.Context, id int64) (*Version, error) {
	return s.scanVersion(s.db.QueryRowContext(ctx, "SELECT id, created_at, username, comment, config, model, sha256, status, COALESCE(error,'') FROM config_versions WHERE id = ?", id))
}

func (s *Store) scanVersion(r *sql.Row) (*Version, error) {
	var v Version
	err := r.Scan(&v.ID, &v.CreatedAt, &v.Username, &v.Comment, &v.Config, &v.Model, &v.SHA256, &v.Status, &v.Error)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &v, err
}

// Versions lists recent versions (without config bodies).
func (s *Store) Versions(ctx context.Context, limit int) ([]Version, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, created_at, username, comment, sha256, status, COALESCE(error,'') FROM config_versions ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Version
	for rows.Next() {
		var v Version
		if err := rows.Scan(&v.ID, &v.CreatedAt, &v.Username, &v.Comment, &v.SHA256, &v.Status, &v.Error); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

var uuidRe = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// PruneVersions deletes config versions beyond the newest keep and those
// created before olderThan (0 and the zero time mean no limit), then the
// blobs that only the deleted versions still referred to: certificates,
// keys and credentials that were removed from the model long ago and were
// kept for rollback alone. The latest applied version always stays. It
// returns how many versions and blobs were deleted.
func (s *Store) PruneVersions(ctx context.Context, keep int, olderThan time.Time) (versions, blobs int, err error) {
	if keep <= 0 && olderThan.IsZero() {
		return 0, 0, nil
	}
	var current int64
	if v, err := s.LastApplied(ctx); err == nil {
		current = v.ID
	} else if !errors.Is(err, ErrNotFound) {
		return 0, 0, err
	}
	var conds []string
	var args []any
	if keep > 0 {
		var edge int64
		err := s.db.QueryRowContext(ctx, "SELECT id FROM config_versions ORDER BY id DESC LIMIT 1 OFFSET ?", keep-1).Scan(&edge)
		if err == nil {
			conds, args = append(conds, "id < ?"), append(args, edge)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return 0, 0, err
		}
	}
	if !olderThan.IsZero() {
		conds, args = append(conds, "created_at < ?"), append(args, olderThan)
	}
	if len(conds) == 0 {
		return 0, 0, nil
	}
	where := "(" + strings.Join(conds, " OR ") + ") AND id <> ?"
	args = append(args, current)

	// What the doomed versions refer to, before they are gone.
	rows, err := s.db.QueryContext(ctx, "SELECT model FROM config_versions WHERE "+where, args...) //nolint:gosec // G202: where is built from the two fixed conditions above, values go through args
	if err != nil {
		return 0, 0, err
	}
	candidates := map[string]bool{}
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			rows.Close()
			return 0, 0, err
		}
		for _, id := range uuidRe.FindAllString(m, -1) {
			candidates[id] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	res, err := s.db.ExecContext(ctx, "DELETE FROM config_versions WHERE "+where, args...) //nolint:gosec // G202: same fixed conditions as above
	if err != nil {
		return 0, 0, err
	}
	n, _ := res.RowsAffected()
	versions = int(n)

	for id := range candidates {
		// Still named by a remaining version, by the settings (PKI, SSO,
		// backups live there) or by a site: keep.
		var used bool
		err := s.db.QueryRowContext(ctx, `SELECT
			    EXISTS(SELECT 1 FROM config_versions WHERE INSTR(model, ?) > 0)
			 OR EXISTS(SELECT 1 FROM settings WHERE INSTR(v, ?) > 0)
			 OR EXISTS(SELECT 1 FROM sites WHERE cert_id = ? OR INSTR(options, ?) > 0 OR INSTR(upstreams, ?) > 0)`,
			id, id, id, id, id).Scan(&used)
		if err != nil {
			return versions, blobs, err
		}
		if used {
			continue
		}
		res, err := s.db.ExecContext(ctx, "DELETE FROM blobs WHERE id = ?", id)
		if err != nil {
			return versions, blobs, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			blobs++
		}
	}
	return versions, blobs, nil
}

// CountVersions returns how many config versions are stored.
func (s *Store) CountVersions(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM config_versions").Scan(&n)
	return n, err
}

// ---------- audit ----------

// AuditEntry is one audit record.
type AuditEntry struct {
	ID        int64
	TS        time.Time
	UserID    *int64
	Username  string
	IP        string
	Action    string
	Target    string
	Details   string
	VersionID *int64
}

// Audit writes an audit record. Every field is cut to its column size: a
// record that is too long (a login attempt with a huge user name) must
// still be written, not rejected.
func (s *Store) Audit(ctx context.Context, e AuditEntry) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO audit_log (user_id, username, ip, action, target, details, version_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
		e.UserID, truncate(e.Username, 64), truncate(e.IP, 64), truncate(e.Action, 64), truncate(e.Target, 255),
		truncate(e.Details, 16000), e.VersionID) // details is TEXT: 64 KiB
	return err
}

// AuditLog returns recent entries.
func (s *Store) AuditLog(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, ts, username, ip, action, target, COALESCE(details,''), version_id FROM audit_log ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var vid sql.NullInt64
		if err := rows.Scan(&e.ID, &e.TS, &e.Username, &e.IP, &e.Action, &e.Target, &e.Details, &vid); err != nil {
			return nil, err
		}
		if vid.Valid {
			e.VersionID = &vid.Int64
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// truncate cuts s to n characters (VARCHAR(n) counts characters, not
// bytes) and drops invalid UTF-8, which the database would refuse.
func truncate(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// ---------- security settings (not part of config versions) ----------

// GetJSON reads a settings key into v; a missing key leaves v unchanged.
func (s *Store) GetJSON(ctx context.Context, key string, v any) error {
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT v FROM settings WHERE k = ?", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(raw), v)
}

// PutJSON stores v under a settings key.
func (s *Store) PutJSON(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "INSERT INTO settings (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)", key, string(b))
	return err
}

// OIDC returns the single-sign-on settings. They live outside the config
// model, so rolling back Caddy's config never changes how people sign in.
func (s *Store) OIDC(ctx context.Context) (model.OIDCConfig, error) {
	c := model.OIDCConfig{Scopes: []string{"openid", "profile", "email"}, GroupsClaim: "groups", DefaultRole: "", ButtonLabel: "SSO"}
	err := s.GetJSON(ctx, "oidc", &c)
	return c, err
}

// SaveOIDC stores the single-sign-on settings.
func (s *Store) SaveOIDC(ctx context.Context, c model.OIDCConfig) error {
	return s.PutJSON(ctx, "oidc", c)
}

// Backup returns the scheduled-backup settings.
func (s *Store) Backup(ctx context.Context) (model.BackupConfig, error) {
	c := model.BackupConfig{IntervalHours: 24, Keep: 7}
	err := s.GetJSON(ctx, "backup", &c)
	return c, err
}

// SaveBackup stores the scheduled-backup settings.
func (s *Store) SaveBackup(ctx context.Context, c model.BackupConfig) error {
	return s.PutJSON(ctx, "backup", c)
}

// ---------- client certificates (not part of config versions) ----------

// ClientCert is a client certificate the panel issued.
type ClientCert struct {
	ID        int64
	Name      string
	Serial    string
	CertPEM   string
	NotBefore time.Time
	NotAfter  time.Time
	CreatedBy string
	CreatedAt time.Time
	RevokedAt *time.Time
}

// Active reports whether the certificate is neither revoked nor expired.
func (c ClientCert) Active(now time.Time) bool { return c.RevokedAt == nil && now.Before(c.NotAfter) }

// ClientCA is the authority that signs client certificates: its certificate
// and its private key sealed with the panel key.
type ClientCA struct {
	CertPEM   string `json:"cert_pem"`
	KeySealed []byte `json:"key_sealed"`
	// Previous are the certificates of replaced authorities whose client
	// certificates were left working; their keys are gone.
	Previous []string `json:"previous,omitempty"`
}

// ClientCA returns the client authority; CertPEM is empty before the first
// certificate is issued.
func (s *Store) ClientCA(ctx context.Context) (ClientCA, error) {
	var c ClientCA
	return c, s.GetJSON(ctx, "client_ca", &c)
}

// SaveClientCA stores the client authority.
func (s *Store) SaveClientCA(ctx context.Context, c ClientCA) error {
	return s.PutJSON(ctx, "client_ca", c)
}

// AddClientCert records an issued certificate.
func (s *Store) AddClientCert(ctx context.Context, c *ClientCert) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO client_certs (name, serial, cert_pem, not_before, not_after, created_by)
		VALUES (?, ?, ?, ?, ?, ?)`, c.Name, c.Serial, c.CertPEM, c.NotBefore.UTC(), c.NotAfter.UTC(), c.CreatedBy)
	if err != nil {
		return err
	}
	c.ID, err = res.LastInsertId()
	return err
}

// ClientCerts lists the issued certificates, newest first.
func (s *Store) ClientCerts(ctx context.Context) ([]ClientCert, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, serial, cert_pem, not_before, not_after, created_by, created_at, revoked_at
		FROM client_certs ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientCert
	for rows.Next() {
		var c ClientCert
		var rev sql.NullTime
		if err := rows.Scan(&c.ID, &c.Name, &c.Serial, &c.CertPEM, &c.NotBefore, &c.NotAfter, &c.CreatedBy, &c.CreatedAt, &rev); err != nil {
			return nil, err
		}
		if rev.Valid {
			c.RevokedAt = &rev.Time
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RevokeClientCert marks a certificate revoked; it reports whether a
// certificate that was still valid changed.
func (s *Store) RevokeClientCert(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, "UPDATE client_certs SET revoked_at = CURRENT_TIMESTAMP(3) WHERE id = ? AND revoked_at IS NULL", id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteClientCert removes a certificate that no longer works (revoked or
// expired) from the list.
func (s *Store) DeleteClientCert(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM client_certs WHERE id = ? AND (revoked_at IS NOT NULL OR not_after < CURRENT_TIMESTAMP(3))", id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RevokeAllClientCerts revokes every certificate that is not revoked yet and
// reports how many there were.
func (s *Store) RevokeAllClientCerts(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, "UPDATE client_certs SET revoked_at = CURRENT_TIMESTAMP(3) WHERE revoked_at IS NULL")
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
