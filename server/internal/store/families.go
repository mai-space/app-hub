package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Member ist ein Familienmitglied mit öffentlicher Identität.
type Member struct {
	UserID   string
	Handle   string
	Role     string
	SignPK   []byte
	EncPK    []byte
	JoinedAt int64
}

// Family mit Mitgliedern.
type Family struct {
	ID        string
	CreatedAt int64
	AIApps    []string
	Members   []Member
}

// Role liefert die Rolle eines Kontos ("" = kein Mitglied).
func (f Family) Role(userID string) string {
	for _, m := range f.Members {
		if m.UserID == userID {
			return m.Role
		}
	}
	return ""
}

// Invite ist eine Einladung (Familie oder Server).
type Invite struct {
	Hint      string
	FamilyID  string
	Role      string
	MaxUses   int
	Uses      int
	ExpiresAt int64
}

// CreateFamily legt eine Familie mit dem Ersteller als admin an.
func (s *Store) CreateFamily(ctx context.Context, id, creator string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		now := s.now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO families (id, created_at) VALUES (?,?)`, id, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO family_members (family_id, user_id, role, joined_at) VALUES (?,?,'admin',?)`, id, creator, now)
		return err
	})
}

// Family lädt eine Familie samt Mitgliedern.
func (s *Store) Family(ctx context.Context, id string) (Family, error) {
	var f Family
	var apps string
	err := s.db.QueryRowContext(ctx, `SELECT id, created_at, ai_apps FROM families WHERE id = ?`, id).Scan(&f.ID, &f.CreatedAt, &apps)
	if errors.Is(err, sql.ErrNoRows) {
		return f, ErrNotFound
	}
	if err != nil {
		return f, err
	}
	_ = json.Unmarshal([]byte(apps), &f.AIApps)
	if f.AIApps == nil {
		f.AIApps = []string{}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT u.id, u.handle, m.role, u.sign_pk, u.enc_pk, m.joined_at
		FROM family_members m JOIN users u ON u.id = m.user_id WHERE m.family_id = ? ORDER BY m.joined_at, u.handle`, id)
	if err != nil {
		return f, err
	}
	defer rows.Close()
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.UserID, &m.Handle, &m.Role, &m.SignPK, &m.EncPK, &m.JoinedAt); err != nil {
			return f, err
		}
		f.Members = append(f.Members, m)
	}
	return f, rows.Err()
}

// FamiliesOf listet die Familien eines Kontos.
func (s *Store) FamiliesOf(ctx context.Context, userID string) ([]Family, error) {
	ids, err := queryStrings(ctx, s.db, `SELECT family_id FROM family_members WHERE user_id = ? ORDER BY joined_at`, userID)
	if err != nil {
		return nil, err
	}
	out := make([]Family, 0, len(ids))
	for _, id := range ids {
		f, err := s.Family(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// DeleteFamily löscht eine Familie samt Familien-Spaces.
func (s *Store) DeleteFamily(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM families WHERE id = ?`, id)
	return err
}

// SetFamilyAIApps setzt die KI-Freigaben.
func (s *Store) SetFamilyAIApps(ctx context.Context, id string, apps []string) error {
	b, _ := json.Marshal(apps)
	_, err := s.db.ExecContext(ctx, `UPDATE families SET ai_apps = ? WHERE id = ?`, string(b), id)
	return err
}

// SetRole ändert eine Rolle; der letzte admin bleibt admin.
func (s *Store) SetRole(ctx context.Context, fid, uid, role string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var cur string
		err := tx.QueryRowContext(ctx, `SELECT role FROM family_members WHERE family_id = ? AND user_id = ?`, fid, uid).Scan(&cur)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if cur == "admin" && role != "admin" {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM family_members WHERE family_id = ? AND role = 'admin'`, fid).Scan(&n); err != nil {
				return err
			}
			if n <= 1 {
				return ErrConflict
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE family_members SET role = ? WHERE family_id = ? AND user_id = ?`, role, fid, uid)
		return err
	})
}

// RemoveFamilyMember entfernt ein Mitglied (letzter admin: ErrConflict).
// Liefert betroffene Spaces (Rotation nötig).
func (s *Store) RemoveFamilyMember(ctx context.Context, fid, uid string) ([]string, error) {
	var affected []string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var role string
		err := tx.QueryRowContext(ctx, `SELECT role FROM family_members WHERE family_id = ? AND user_id = ?`, fid, uid).Scan(&role)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var admins, total int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE role = 'admin'), COUNT(*) FROM family_members WHERE family_id = ?`, fid).Scan(&admins, &total); err != nil {
			return err
		}
		if role == "admin" && admins <= 1 && total > 1 {
			return ErrConflict
		}
		affected, err = removeFamilyMember(ctx, tx, fid, uid)
		if err != nil {
			return err
		}
		if total == 1 {
			_, err = tx.ExecContext(ctx, `DELETE FROM families WHERE id = ?`, fid)
		}
		return err
	})
	return affected, err
}

// removeFamilyMember entfernt ohne Prüfungen; Familien- und zugehörige
// geteilte Spaces brauchen danach eine Rotation. Spaces, die das Mitglied
// angelegt hat, gehen an ein verbleibendes Mitglied über.
func removeFamilyMember(ctx context.Context, tx *sql.Tx, fid, uid string) ([]string, error) {
	affected, err := queryStrings(ctx, tx, `SELECT id FROM spaces WHERE family_id = ? AND (kind = 'family' OR id IN (SELECT space_id FROM space_members WHERE user_id = ?))`, fid, uid)
	if err != nil {
		return nil, err
	}
	for _, st := range []struct {
		q    string
		args []any
	}{
		{`DELETE FROM family_members WHERE family_id = ? AND user_id = ?`, []any{fid, uid}},
		{`DELETE FROM space_members WHERE user_id = ? AND space_id IN (SELECT id FROM spaces WHERE family_id = ? AND kind = 'shared')`, []any{uid, fid}},
		{`DELETE FROM wraps WHERE user_id = ? AND space_id IN (SELECT id FROM spaces WHERE family_id = ?)`, []any{uid, fid}},
		{`UPDATE spaces SET rotation_needed = 1 WHERE id IN (SELECT value FROM json_each(?))`, []any{jsonList(affected)}},
		// Familien-Spaces: neuer Besitzer ist das dienstälteste Mitglied.
		{`UPDATE spaces SET owner_id = (SELECT user_id FROM family_members WHERE family_id = ? ORDER BY joined_at LIMIT 1)
			WHERE family_id = ? AND kind = 'family' AND owner_id = ?`, []any{fid, fid, uid}},
		// Geteilte Spaces: ein verbleibendes Mitglied übernimmt.
		{`UPDATE spaces SET owner_id = (SELECT user_id FROM space_members m WHERE m.space_id = spaces.id ORDER BY user_id LIMIT 1)
			WHERE family_id = ? AND kind = 'shared' AND owner_id = ?`, []any{fid, uid}},
		{`DELETE FROM spaces WHERE family_id = ? AND (owner_id IS NULL OR (kind = 'shared' AND id NOT IN (SELECT space_id FROM space_members)))`, []any{fid}},
	} {
		if _, err := tx.ExecContext(ctx, st.q, st.args...); err != nil {
			return nil, err
		}
	}
	return affected, nil
}

func jsonList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// PutInvite speichert eine Einladung (familyID "" = Server-Einladung).
func (s *Store) PutInvite(ctx context.Context, hash []byte, hint, familyID, role string, maxUses int, createdBy string, exp int64) error {
	var fid any
	if familyID != "" {
		fid = familyID
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO invites (code_hash, hint, family_id, role, max_uses, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?)`,
		hash, hint, fid, role, maxUses, createdBy, s.now(), exp)
	return err
}

// Invites listet offene Einladungen einer Familie.
func (s *Store) Invites(ctx context.Context, fid string) ([]Invite, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hint, role, max_uses, uses, expires_at FROM invites WHERE family_id = ? AND expires_at >= ? AND uses < max_uses ORDER BY created_at`, fid, s.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Invite{}
	for rows.Next() {
		i := Invite{FamilyID: fid}
		if err := rows.Scan(&i.Hint, &i.Role, &i.MaxUses, &i.Uses, &i.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// CheckInvite prüft eine Einladung, ohne sie zu verbrauchen.
func (s *Store) CheckInvite(ctx context.Context, hash []byte) (Invite, error) {
	var i Invite
	var fid sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT hint, family_id, role, max_uses, uses, expires_at FROM invites WHERE code_hash = ?`, hash).
		Scan(&i.Hint, &fid, &i.Role, &i.MaxUses, &i.Uses, &i.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return i, ErrGone
	}
	if err != nil {
		return i, err
	}
	i.FamilyID = fid.String
	if i.ExpiresAt < s.now() || i.Uses >= i.MaxUses {
		return i, ErrGone
	}
	return i, nil
}

func useInvite(ctx context.Context, tx *sql.Tx, hash []byte, now int64) (familyID, role string, err error) {
	var fid sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT family_id, role FROM invites WHERE code_hash = ? AND expires_at >= ? AND uses < max_uses`, hash, now).Scan(&fid, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrGone
	}
	if err != nil {
		return "", "", err
	}
	_, err = tx.ExecContext(ctx, `UPDATE invites SET uses = uses + 1 WHERE code_hash = ?`, hash)
	return fid.String, role, err
}

// AcceptInvite: angemeldetes Konto tritt der Familie der Einladung bei.
func (s *Store) AcceptInvite(ctx context.Context, hash []byte, userID string) (string, error) {
	var familyID string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		fid, role, err := useInvite(ctx, tx, hash, s.now())
		if err != nil {
			return err
		}
		if fid == "" {
			return ErrNotFound // Server-Einladungen gelten nur bei der Registrierung
		}
		familyID = fid
		_, err = tx.ExecContext(ctx, `INSERT INTO family_members (family_id, user_id, role, joined_at) VALUES (?,?,?,?)`, fid, userID, role, s.now())
		if isUnique(err) {
			return ErrConflict
		}
		return err
	})
	return familyID, err
}
