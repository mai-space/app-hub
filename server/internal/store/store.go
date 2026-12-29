// Paket store hält alle Metadaten und Chiffrate in SQLite.
//
// Der Server speichert ausschließlich Chiffrate, öffentliche Schlüssel und
// Verwaltungsdaten – nie Klartext von App-Inhalten.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	ErrGone     = errors.New("gone")
)

// Store kapselt die Datenbank.
type Store struct {
	db  *sql.DB
	Now func() time.Time
}

// Open öffnet (oder erzeugt) die Datenbank und spielt das Schema ein.
func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Eine Verbindung: SQLite schreibt ohnehin seriell; so gibt es kein SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, Now: time.Now}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close schließt die Datenbank.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) now() int64 { return s.Now().Unix() }

// NewID erzeugt eine Server-ID mit Präfix (z. B. "usr_" + 32 Hex).
func NewID(prefix string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}

// Schema-Migrationen: nur anhängen.
var migrations = []string{
	`CREATE TABLE users (
		id TEXT PRIMARY KEY,
		handle TEXT NOT NULL UNIQUE,
		sign_pk BLOB NOT NULL,
		enc_pk BLOB NOT NULL,
		is_admin INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		recovery_auth_pk BLOB,
		recovery_bundle BLOB
	);
	CREATE TABLE devices (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		pk BLOB NOT NULL UNIQUE,
		name TEXT NOT NULL,
		platform TEXT NOT NULL,
		app TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		last_seen_at INTEGER NOT NULL
	);
	CREATE TABLE revoked_keys (pk BLOB PRIMARY KEY, revoked_at INTEGER NOT NULL);
	CREATE TABLE challenges (
		challenge BLOB PRIMARY KEY,
		purpose TEXT NOT NULL,
		subject TEXT NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE TABLE tokens (
		hash BLOB PRIMARY KEY,
		device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
		expires_at INTEGER NOT NULL
	);
	CREATE TABLE links (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		bundle BLOB NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE TABLE families (
		id TEXT PRIMARY KEY,
		created_at INTEGER NOT NULL,
		ai_apps TEXT NOT NULL DEFAULT '[]'
	);
	CREATE TABLE family_members (
		family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		role TEXT NOT NULL,
		joined_at INTEGER NOT NULL,
		PRIMARY KEY (family_id, user_id)
	);
	CREATE TABLE invites (
		code_hash BLOB PRIMARY KEY,
		hint TEXT NOT NULL,
		family_id TEXT REFERENCES families(id) ON DELETE CASCADE,
		role TEXT NOT NULL,
		max_uses INTEGER NOT NULL,
		uses INTEGER NOT NULL DEFAULT 0,
		created_by TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE TABLE spaces (
		id TEXT PRIMARY KEY,
		app TEXT NOT NULL,
		kind TEXT NOT NULL,
		family_id TEXT REFERENCES families(id) ON DELETE CASCADE,
		owner_id TEXT,
		created_at INTEGER NOT NULL,
		epoch INTEGER NOT NULL DEFAULT 1,
		seq INTEGER NOT NULL DEFAULT 0,
		meta BLOB,
		rotation_needed INTEGER NOT NULL DEFAULT 0
	);
	CREATE UNIQUE INDEX spaces_personal ON spaces(app, owner_id) WHERE kind = 'personal';
	CREATE UNIQUE INDEX spaces_family ON spaces(app, family_id) WHERE kind = 'family';
	CREATE TABLE space_members (
		space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		PRIMARY KEY (space_id, user_id)
	);
	CREATE TABLE wraps (
		space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
		epoch INTEGER NOT NULL,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		signer_id TEXT NOT NULL,
		wrapped BLOB NOT NULL,
		signature BLOB NOT NULL,
		created_at INTEGER NOT NULL,
		PRIMARY KEY (space_id, epoch, user_id, signer_id)
	);
	CREATE TABLE records (
		space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
		id TEXT NOT NULL,
		rev INTEGER NOT NULL,
		epoch INTEGER NOT NULL,
		deleted INTEGER NOT NULL,
		ciphertext BLOB NOT NULL,
		updated_at INTEGER NOT NULL,
		PRIMARY KEY (space_id, id)
	);
	CREATE INDEX records_rev ON records(space_id, rev);
	CREATE TABLE blobs (
		space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
		id TEXT NOT NULL,
		size INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		PRIMARY KEY (space_id, id)
	);
	CREATE TABLE ai_usage (
		user_id TEXT NOT NULL,
		app TEXT NOT NULL,
		day TEXT NOT NULL,
		requests INTEGER NOT NULL DEFAULT 0,
		prompt_tokens INTEGER NOT NULL DEFAULT 0,
		completion_tokens INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (user_id, app, day)
	);`,
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (v INTEGER NOT NULL)`); err != nil {
		return err
	}
	var v int
	err := s.db.QueryRow(`SELECT v FROM schema_version`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := s.db.Exec(`INSERT INTO schema_version (v) VALUES (0)`); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(`UPDATE schema_version SET v = ?`, i+1); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// tx führt fn in einer Transaktion aus.
func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Cleanup entfernt abgelaufene Challenges, Tokens, Kopplungen und Einladungen.
func (s *Store) Cleanup(ctx context.Context) error {
	now := s.now()
	for _, q := range []string{
		`DELETE FROM challenges WHERE expires_at < ?`,
		`DELETE FROM tokens WHERE expires_at < ?`,
		`DELETE FROM links WHERE expires_at < ?`,
		`DELETE FROM invites WHERE expires_at < ?`,
	} {
		if _, err := s.db.ExecContext(ctx, q, now); err != nil {
			return err
		}
	}
	return nil
}
