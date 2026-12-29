package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
)

// User ist ein Konto.
type User struct {
	ID        string
	Handle    string
	SignPK    []byte
	EncPK     []byte
	IsAdmin   bool
	CreatedAt int64
}

// Device ist eine App-Installation.
type Device struct {
	ID         string
	UserID     string
	PK         []byte
	Name       string
	Platform   string
	App        string
	CreatedAt  int64
	LastSeenAt int64
}

// Session ist ein gültiger Token mit Gerät und Konto.
type Session struct {
	User   User
	Device Device
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// CountUsers zählt Konten.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// IsRevoked meldet, ob ein Geräteschlüssel gesperrt ist.
func (s *Store) IsRevoked(ctx context.Context, pk []byte) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM revoked_keys WHERE pk = ?`, pk).Scan(&n)
	return n > 0, err
}

// Registration bündelt alles, was beim Anlegen eines Kontos entsteht.
type Registration struct {
	User       User
	Device     Device
	InviteHash []byte // optional: wird verbraucht
	TokenHash  []byte
	TokenExp   int64
}

// Register legt Konto + Gerät + Token an und verbraucht ggf. die Einladung.
// Liefert die Familie, der beigetreten wurde ("" = keine).
func (s *Store) Register(ctx context.Context, r Registration) (familyID string, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		now := s.now()
		if r.User.IsAdmin {
			// Einrichtung nur, solange es noch kein Konto gibt.
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return ErrConflict
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO users (id, handle, sign_pk, enc_pk, is_admin, created_at) VALUES (?,?,?,?,?,?)`,
			r.User.ID, r.User.Handle, r.User.SignPK, r.User.EncPK, r.User.IsAdmin, now)
		if isUnique(err) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if err := insertDevice(ctx, tx, r.Device, now); err != nil {
			return err
		}
		if r.InviteHash != nil {
			fid, role, err := useInvite(ctx, tx, r.InviteHash, now)
			if err != nil {
				return err
			}
			if fid != "" {
				if _, err := tx.ExecContext(ctx, `INSERT INTO family_members (family_id, user_id, role, joined_at) VALUES (?,?,?,?)`,
					fid, r.User.ID, role, now); err != nil {
					return err
				}
				familyID = fid
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO tokens (hash, device_id, expires_at) VALUES (?,?,?)`, r.TokenHash, r.Device.ID, r.TokenExp)
		return err
	})
	return familyID, err
}

func insertDevice(ctx context.Context, tx *sql.Tx, d Device, now int64) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM revoked_keys WHERE pk = ?`, d.PK).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrGone
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO devices (id, user_id, pk, name, platform, app, created_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?)`,
		d.ID, d.UserID, d.PK, d.Name, d.Platform, d.App, now, now)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// AddDevice nimmt ein weiteres Gerät auf und legt einen Token an.
func (s *Store) AddDevice(ctx context.Context, d Device, tokenHash []byte, exp int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := insertDevice(ctx, tx, d, s.now()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO tokens (hash, device_id, expires_at) VALUES (?,?,?)`, tokenHash, d.ID, exp)
		return err
	})
}

const userCols = `u.id, u.handle, u.sign_pk, u.enc_pk, u.is_admin, u.created_at`

func scanUser(sc interface{ Scan(...any) error }) (User, error) {
	var u User
	err := sc.Scan(&u.ID, &u.Handle, &u.SignPK, &u.EncPK, &u.IsAdmin, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

// UserByID lädt ein Konto.
func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users u WHERE u.id = ?`, id))
}

// UserByHandle lädt ein Konto über das Kürzel.
func (s *Store) UserByHandle(ctx context.Context, handle string) (User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users u WHERE u.handle = ?`, handle))
}

// ListUsers listet alle Konten (Admin).
func (s *Store) ListUsers(ctx context.Context) ([]User, map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users u ORDER BY u.created_at`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	counts := map[string]int{}
	r2, err := s.db.QueryContext(ctx, `SELECT user_id, COUNT(*) FROM devices GROUP BY user_id`)
	if err != nil {
		return nil, nil, err
	}
	defer r2.Close()
	for r2.Next() {
		var id string
		var n int
		if err := r2.Scan(&id, &n); err != nil {
			return nil, nil, err
		}
		counts[id] = n
	}
	return out, counts, r2.Err()
}

// DeleteUser löscht ein Konto samt Geräten (Schlüssel werden gesperrt),
// verlässt Familien und entfernt es aus Spaces.
func (s *Store) DeleteUser(ctx context.Context, id string) ([]string, error) {
	var affected []string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		now := s.now()
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO revoked_keys (pk, revoked_at) SELECT pk, ? FROM devices WHERE user_id = ?`, now, id); err != nil {
			return err
		}
		fams, err := queryStrings(ctx, tx, `SELECT family_id FROM family_members WHERE user_id = ?`, id)
		if err != nil {
			return err
		}
		for _, f := range fams {
			a, err := removeFamilyMember(ctx, tx, f, id)
			if err != nil {
				return err
			}
			affected = append(affected, a...)
		}
		a, err := queryStrings(ctx, tx, `SELECT space_id FROM space_members WHERE user_id = ?`, id)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE spaces SET rotation_needed = 1 WHERE id IN (SELECT space_id FROM space_members WHERE user_id = ?)`, id); err != nil {
			return err
		}
		affected = append(affected, a...)
		// Persönliche Spaces verschwinden; geteilte gehen an ein anderes Mitglied.
		for _, q := range []string{
			`DELETE FROM spaces WHERE kind = 'personal' AND owner_id = ?`,
			`DELETE FROM space_members WHERE user_id = ?`,
			`UPDATE spaces SET owner_id = (SELECT user_id FROM space_members m WHERE m.space_id = spaces.id ORDER BY user_id LIMIT 1) WHERE kind = 'shared' AND owner_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM spaces WHERE owner_id IS NULL`); err != nil {
			return err
		}
		// Familien ohne Mitglieder verschwinden.
		if _, err := tx.ExecContext(ctx, `DELETE FROM families WHERE id NOT IN (SELECT family_id FROM family_members)`); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
	return affected, err
}

func queryStrings(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

const deviceCols = `d.id, d.user_id, d.pk, d.name, d.platform, d.app, d.created_at, d.last_seen_at`

func scanDevice(sc interface{ Scan(...any) error }) (Device, error) {
	var d Device
	err := sc.Scan(&d.ID, &d.UserID, &d.PK, &d.Name, &d.Platform, &d.App, &d.CreatedAt, &d.LastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// DeviceByPK lädt ein Gerät über seinen öffentlichen Schlüssel.
func (s *Store) DeviceByPK(ctx context.Context, pk []byte) (Device, error) {
	return scanDevice(s.db.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices d WHERE d.pk = ?`, pk))
}

// Devices listet die Geräte eines Kontos.
func (s *Store) Devices(ctx context.Context, userID string) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+deviceCols+` FROM devices d WHERE d.user_id = ? ORDER BY d.created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RevokeDevice löscht ein Gerät und sperrt seinen Schlüssel.
func (s *Store) RevokeDevice(ctx context.Context, userID, deviceID string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var pk []byte
		err := tx.QueryRowContext(ctx, `SELECT pk FROM devices WHERE id = ? AND user_id = ?`, deviceID, userID).Scan(&pk)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO revoked_keys (pk, revoked_at) VALUES (?,?)`, pk, s.now()); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM devices WHERE id = ?`, deviceID)
		return err
	})
}

// PutChallenge speichert eine einmalige Challenge.
func (s *Store) PutChallenge(ctx context.Context, ch []byte, purpose, subject string, exp int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO challenges (challenge, purpose, subject, expires_at) VALUES (?,?,?,?)`, ch, purpose, subject, exp)
	return err
}

// TakeChallenge verbraucht eine Challenge; ErrGone, wenn unbekannt/abgelaufen/fremd.
func (s *Store) TakeChallenge(ctx context.Context, ch []byte, purpose, subject string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM challenges WHERE challenge = ? AND purpose = ? AND subject = ? AND expires_at >= ?`,
		ch, purpose, subject, s.now())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrGone
	}
	return nil
}

// HashToken liefert den gespeicherten Hash eines Tokens.
func HashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// PutToken legt einen Token für ein Gerät an.
func (s *Store) PutToken(ctx context.Context, hash []byte, deviceID string, exp int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO tokens (hash, device_id, expires_at) VALUES (?,?,?)`, hash, deviceID, exp)
	return err
}

// DeleteToken meldet einen Token ab.
func (s *Store) DeleteToken(ctx context.Context, hash []byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM tokens WHERE hash = ?`, hash)
	return err
}

// SessionByToken prüft einen Token.
func (s *Store) SessionByToken(ctx context.Context, hash []byte) (Session, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+userCols+`, `+deviceCols+`
		FROM tokens t JOIN devices d ON d.id = t.device_id JOIN users u ON u.id = d.user_id
		WHERE t.hash = ? AND t.expires_at >= ?`, hash, s.now())
	var se Session
	u, d := &se.User, &se.Device
	err := row.Scan(&u.ID, &u.Handle, &u.SignPK, &u.EncPK, &u.IsAdmin, &u.CreatedAt,
		&d.ID, &d.UserID, &d.PK, &d.Name, &d.Platform, &d.App, &d.CreatedAt, &d.LastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return se, ErrNotFound
	}
	return se, err
}

// TouchDevice aktualisiert last_seen_at (höchstens minütlich genau).
func (s *Store) TouchDevice(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE devices SET last_seen_at = ? WHERE id = ? AND last_seen_at < ?`, s.now(), id, s.now()-60)
	return err
}

// PutRecovery speichert den Wiederherstellungsstand.
func (s *Store) PutRecovery(ctx context.Context, userID string, authPK, bundle []byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET recovery_auth_pk = ?, recovery_bundle = ? WHERE id = ?`, authPK, bundle, userID)
	return err
}

// Recovery lädt Wiederherstellungsdaten über das Kürzel.
func (s *Store) Recovery(ctx context.Context, handle string) (userID string, authPK, bundle []byte, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT id, recovery_auth_pk, recovery_bundle FROM users WHERE handle = ?`, handle).Scan(&userID, &authPK, &bundle)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	if err == nil && authPK == nil {
		err = ErrNotFound
	}
	return
}

// PutLink speichert eine Kopplung.
func (s *Store) PutLink(ctx context.Context, id, userID string, bundle []byte, exp int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO links (id, user_id, bundle, expires_at) VALUES (?,?,?,?)`, id, userID, bundle, exp)
	return err
}

// TakeLink liefert eine Kopplung genau einmal.
func (s *Store) TakeLink(ctx context.Context, id string) ([]byte, error) {
	var bundle []byte
	err := s.tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT bundle FROM links WHERE id = ? AND expires_at >= ?`, id, s.now()).Scan(&bundle)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrGone
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM links WHERE id = ?`, id)
		return err
	})
	return bundle, err
}

// SharesWith meldet, ob zwei Konten eine Familie oder einen Space teilen.
func (s *Store) SharesWith(ctx context.Context, a, b string) (bool, error) {
	if a == b {
		return true, nil
	}
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM family_members x JOIN family_members y ON x.family_id = y.family_id WHERE x.user_id = ? AND y.user_id = ?)
		+ (SELECT COUNT(*) FROM space_members x JOIN space_members y ON x.space_id = y.space_id WHERE x.user_id = ? AND y.user_id = ?)`,
		a, b, a, b).Scan(&n)
	return n > 0, err
}
