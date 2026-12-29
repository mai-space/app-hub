package store

import (
	"context"
	"database/sql"
	"errors"
)

// Space ist ein verschlüsselter App-Datenbereich.
type Space struct {
	ID             string
	App            string
	Kind           string // personal | family | shared
	FamilyID       string
	OwnerID        string
	CreatedAt      int64
	Epoch          int
	Seq            int64
	Meta           []byte
	RotationNeeded bool
}

// Wrap ist ein verpackter Space-Schlüssel.
type Wrap struct {
	SpaceID   string
	Epoch     int
	UserID    string
	SignerID  string
	Wrapped   []byte
	Signature []byte
}

// Record ist ein verschlüsselter Datensatz.
type Record struct {
	ID         string
	Rev        int64
	Epoch      int
	Deleted    bool
	Ciphertext []byte
	UpdatedAt  int64
}

// Change ist eine Schreibanfrage.
type Change struct {
	ID         string
	BaseRev    int64
	Epoch      int
	Deleted    bool
	Ciphertext []byte
}

// PushResult ist das Ergebnis je Änderung.
type PushResult struct {
	ID      string
	OK      bool
	Rev     int64
	Current *Record
}

// ErrStaleEpoch: Schreiben mit veralteter Schlüssel-Epoche.
var ErrStaleEpoch = errors.New("stale_epoch")

// ExistsError meldet einen bereits vorhandenen eindeutigen Space.
type ExistsError struct{ SpaceID string }

func (e *ExistsError) Error() string { return "space exists: " + e.SpaceID }

const spaceCols = `s.id, s.app, s.kind, COALESCE(s.family_id, ''), COALESCE(s.owner_id, ''), s.created_at, s.epoch, s.seq, s.meta, s.rotation_needed`

func scanSpace(sc interface{ Scan(...any) error }) (Space, error) {
	var sp Space
	err := sc.Scan(&sp.ID, &sp.App, &sp.Kind, &sp.FamilyID, &sp.OwnerID, &sp.CreatedAt, &sp.Epoch, &sp.Seq, &sp.Meta, &sp.RotationNeeded)
	if errors.Is(err, sql.ErrNoRows) {
		return sp, ErrNotFound
	}
	return sp, err
}

// memberSQL: alle Konten mit Zugriff auf Space ?1 (Familien-Spaces über die Familie).
const memberSQL = `SELECT user_id FROM space_members WHERE space_id = ?1
	UNION SELECT m.user_id FROM family_members m JOIN spaces s ON s.family_id = m.family_id WHERE s.id = ?1 AND s.kind = 'family'`

// CreateSpace legt einen Space samt erster Wraps an.
func (s *Store) CreateSpace(ctx context.Context, sp Space, members []string, wraps []Wrap) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var existing string
		var err error
		switch sp.Kind {
		case "personal":
			err = tx.QueryRowContext(ctx, `SELECT id FROM spaces WHERE kind = 'personal' AND app = ? AND owner_id = ?`, sp.App, sp.OwnerID).Scan(&existing)
		case "family":
			err = tx.QueryRowContext(ctx, `SELECT id FROM spaces WHERE kind = 'family' AND app = ? AND family_id = ?`, sp.App, sp.FamilyID).Scan(&existing)
		default:
			err = sql.ErrNoRows
		}
		if err == nil {
			return &ExistsError{SpaceID: existing}
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var fid any
		if sp.FamilyID != "" {
			fid = sp.FamilyID
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO spaces (id, app, kind, family_id, owner_id, created_at, epoch, seq, meta) VALUES (?,?,?,?,?,?,1,0,?)`,
			sp.ID, sp.App, sp.Kind, fid, sp.OwnerID, s.now(), sp.Meta)
		if isUnique(err) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		for _, m := range members {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO space_members (space_id, user_id) VALUES (?,?)`, sp.ID, m); err != nil {
				return err
			}
		}
		return insertWraps(ctx, tx, wraps, s.now())
	})
}

func insertWraps(ctx context.Context, tx *sql.Tx, wraps []Wrap, now int64) error {
	for _, w := range wraps {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO wraps (space_id, epoch, user_id, signer_id, wrapped, signature, created_at) VALUES (?,?,?,?,?,?,?)`,
			w.SpaceID, w.Epoch, w.UserID, w.SignerID, w.Wrapped, w.Signature, now); err != nil {
			return err
		}
	}
	return nil
}

// Space lädt einen Space.
func (s *Store) Space(ctx context.Context, id string) (Space, error) {
	return scanSpace(s.db.QueryRowContext(ctx, `SELECT `+spaceCols+` FROM spaces s WHERE s.id = ?`, id))
}

// SpacesOf listet die Spaces, auf die ein Konto Zugriff hat (app "" = alle).
func (s *Store) SpacesOf(ctx context.Context, userID, app string) ([]Space, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+spaceCols+` FROM spaces s
		WHERE (?2 = '' OR s.app = ?2) AND (
			s.id IN (SELECT space_id FROM space_members WHERE user_id = ?1)
			OR (s.kind = 'family' AND s.family_id IN (SELECT family_id FROM family_members WHERE user_id = ?1)))
		ORDER BY s.created_at, s.id`, userID, app)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Space{}
	for rows.Next() {
		sp, err := scanSpace(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sp)
	}
	return out, rows.Err()
}

// SpaceMembers liefert alle Konten mit Zugriff (ID, Kürzel).
func (s *Store) SpaceMembers(ctx context.Context, id string) ([]Member, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT u.id, u.handle, u.sign_pk, u.enc_pk FROM users u WHERE u.id IN (`+memberSQL+`) ORDER BY u.handle`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Member{}
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.UserID, &m.Handle, &m.SignPK, &m.EncPK); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// IsMember meldet, ob ein Konto Zugriff auf einen Space hat.
func (s *Store) IsMember(ctx context.Context, spaceID, userID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (`+memberSQL+`) WHERE user_id = ?2`, spaceID, userID).Scan(&n)
	return n > 0, err
}

// MissingWraps: Mitglieder ohne Wrap der aktuellen Epoche.
func (s *Store) MissingWraps(ctx context.Context, sp Space) ([]string, error) {
	out, err := queryStrings(ctx, s.db, `SELECT user_id FROM (`+memberSQL+`)
		WHERE user_id NOT IN (SELECT user_id FROM wraps WHERE space_id = ?1 AND epoch = ?2) ORDER BY user_id`, sp.ID, sp.Epoch)
	if out == nil {
		out = []string{}
	}
	return out, err
}

// SetMeta ersetzt die verschlüsselten Metadaten.
func (s *Store) SetMeta(ctx context.Context, id string, meta []byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE spaces SET meta = ? WHERE id = ?`, meta, id)
	return err
}

// DeleteSpace löscht einen Space samt Datensätzen.
func (s *Store) DeleteSpace(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM spaces WHERE id = ?`, id)
	return err
}

// AddSpaceMember fügt ein Mitglied zu einem geteilten Space hinzu.
func (s *Store) AddSpaceMember(ctx context.Context, id, uid string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO space_members (space_id, user_id) VALUES (?,?)`, id, uid)
	return err
}

// RemoveSpaceMember entfernt ein Mitglied; Rotation wird nötig.
func (s *Store) RemoveSpaceMember(ctx context.Context, id, uid string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM space_members WHERE space_id = ? AND user_id = ?`, id, uid)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM wraps WHERE space_id = ? AND user_id = ?`, id, uid); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE spaces SET rotation_needed = 1 WHERE id = ?`, id); err != nil {
			return err
		}
		// Ging der Besitzer, übernimmt ein anderes Mitglied; ohne Mitglieder verschwindet der Space.
		if _, err := tx.ExecContext(ctx, `UPDATE spaces SET owner_id = (SELECT user_id FROM space_members WHERE space_id = ?1 ORDER BY user_id LIMIT 1) WHERE id = ?1 AND owner_id = ?2`, id, uid); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM spaces WHERE id = ? AND owner_id IS NULL`, id)
		return err
	})
}

// WrapsFor liefert die Wraps eines Kontos für einen Space (alle Epochen).
func (s *Store) WrapsFor(ctx context.Context, spaceID, userID string) ([]Wrap, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT space_id, epoch, user_id, signer_id, wrapped, signature FROM wraps WHERE space_id = ? AND user_id = ? ORDER BY epoch, created_at`, spaceID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Wrap{}
	for rows.Next() {
		var w Wrap
		if err := rows.Scan(&w.SpaceID, &w.Epoch, &w.UserID, &w.SignerID, &w.Wrapped, &w.Signature); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// AddWraps speichert zusätzliche Wraps.
func (s *Store) AddWraps(ctx context.Context, wraps []Wrap) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return insertWraps(ctx, tx, wraps, s.now()) })
}

// Rotate erhöht die Epoche, wenn sie noch expectedOld ist.
func (s *Store) Rotate(ctx context.Context, id string, expectedOld int, wraps []Wrap) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE spaces SET epoch = epoch + 1, rotation_needed = 0 WHERE id = ? AND epoch = ?`, id, expectedOld)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleEpoch
		}
		return insertWraps(ctx, tx, wraps, s.now())
	})
}

// Push schreibt Änderungen bedingt (base_rev) und liefert die neue seq.
func (s *Store) Push(ctx context.Context, spaceID string, changes []Change) ([]PushResult, int64, error) {
	results := make([]PushResult, 0, len(changes))
	var seq int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var epoch int
		if err := tx.QueryRowContext(ctx, `SELECT epoch, seq FROM spaces WHERE id = ?`, spaceID).Scan(&epoch, &seq); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		for _, c := range changes {
			if c.Epoch != epoch {
				return ErrStaleEpoch
			}
		}
		now := s.now()
		for _, c := range changes {
			var cur Record
			err := tx.QueryRowContext(ctx, `SELECT id, rev, epoch, deleted, ciphertext, updated_at FROM records WHERE space_id = ? AND id = ?`, spaceID, c.ID).
				Scan(&cur.ID, &cur.Rev, &cur.Epoch, &cur.Deleted, &cur.Ciphertext, &cur.UpdatedAt)
			exists := err == nil
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if (exists && cur.Rev != c.BaseRev) || (!exists && c.BaseRev != 0) {
				if !exists {
					// Unbekannte base_rev auf neuer ID: als neu behandeln wäre falsch → Konflikt ohne Stand.
					results = append(results, PushResult{ID: c.ID})
					continue
				}
				cc := cur
				results = append(results, PushResult{ID: c.ID, Current: &cc})
				continue
			}
			seq++
			if _, err := tx.ExecContext(ctx, `INSERT INTO records (space_id, id, rev, epoch, deleted, ciphertext, updated_at) VALUES (?,?,?,?,?,?,?)
				ON CONFLICT (space_id, id) DO UPDATE SET rev = excluded.rev, epoch = excluded.epoch, deleted = excluded.deleted, ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
				spaceID, c.ID, seq, c.Epoch, c.Deleted, c.Ciphertext, now); err != nil {
				return err
			}
			results = append(results, PushResult{ID: c.ID, OK: true, Rev: seq})
		}
		_, err := tx.ExecContext(ctx, `UPDATE spaces SET seq = ? WHERE id = ?`, seq, spaceID)
		return err
	})
	return results, seq, err
}

// Changes liefert Datensätze mit rev > since.
func (s *Store) Changes(ctx context.Context, spaceID string, since int64, limit int) ([]Record, bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, rev, epoch, deleted, ciphertext, updated_at FROM records WHERE space_id = ? AND rev > ? ORDER BY rev LIMIT ?`, spaceID, since, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []Record{}
	for rows.Next() {
		var r Record
		if err := rows.Scan(&r.ID, &r.Rev, &r.Epoch, &r.Deleted, &r.Ciphertext, &r.UpdatedAt); err != nil {
			return nil, false, err
		}
		out = append(out, r)
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, rows.Err()
}

// PutBlob vermerkt einen Blob (Inhalt liegt im Dateisystem).
func (s *Store) PutBlob(ctx context.Context, spaceID, id string, size int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO blobs (space_id, id, size, created_at) VALUES (?,?,?,?)`, spaceID, id, size, s.now())
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// BlobExists prüft, ob ein Blob vermerkt ist.
func (s *Store) BlobExists(ctx context.Context, spaceID, id string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM blobs WHERE space_id = ? AND id = ?`, spaceID, id).Scan(&n)
	return n > 0, err
}

// DeleteBlob entfernt den Vermerk.
func (s *Store) DeleteBlob(ctx context.Context, spaceID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM blobs WHERE space_id = ? AND id = ?`, spaceID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AllBlobIDs liefert alle vermerkten Blobs (für das Aufräumen verwaister Dateien).
func (s *Store) AllBlobIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT space_id || '/' || id FROM blobs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out[k] = true
	}
	return out, rows.Err()
}

// AddAIUsage zählt eine KI-Anfrage (nur Zähler, keine Inhalte).
func (s *Store) AddAIUsage(ctx context.Context, userID, app string, prompt, completion int) error {
	day := s.Now().UTC().Format("2006-01-02")
	_, err := s.db.ExecContext(ctx, `INSERT INTO ai_usage (user_id, app, day, requests, prompt_tokens, completion_tokens) VALUES (?,?,?,1,?,?)
		ON CONFLICT (user_id, app, day) DO UPDATE SET requests = requests + 1, prompt_tokens = prompt_tokens + excluded.prompt_tokens, completion_tokens = completion_tokens + excluded.completion_tokens`,
		userID, app, day, prompt, completion)
	return err
}

// Stats für die Administration.
type Stats struct {
	Users, Families, Spaces, Records int64
	BlobBytes, AIRequests            int64
}

// Stats zählt Bestände.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	var st Stats
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM families), (SELECT COUNT(*) FROM spaces),
		(SELECT COUNT(*) FROM records), (SELECT COALESCE(SUM(size),0) FROM blobs), (SELECT COALESCE(SUM(requests),0) FROM ai_usage)`).
		Scan(&st.Users, &st.Families, &st.Spaces, &st.Records, &st.BlobBytes, &st.AIRequests)
	return st, err
}
