package api

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/mai-space/app-hub/server/internal/store"
	"github.com/mai-space/app-hub/server/pkg/hubcrypto"
)

type identityJSON struct {
	SignPK b64 `json:"sign_pk"`
	EncPK  b64 `json:"enc_pk"`
}

type deviceReq struct {
	PK       b64    `json:"pk"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	App      string `json:"app"`
	IssuedAt int64  `json:"issued_at"`
	Cert     b64    `json:"cert"`
}

// check prüft Felder und Zertifikat eines Geräts gegen die Identität.
func (d *deviceReq) check(signPK []byte, now time.Time) string {
	if len(d.PK) != 32 {
		return "device.pk muss 32 Byte haben"
	}
	if d.App != "*" && !validApp(d.App) {
		return "device.app ungültig"
	}
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" || len(d.Name) > 64 {
		d.Name = "Gerät"
	}
	if len(d.Platform) > 32 {
		d.Platform = d.Platform[:32]
	}
	if d.Platform == "" {
		d.Platform = "unknown"
	}
	skew := now.Unix() - d.IssuedAt
	if skew > 600 || skew < -600 {
		return "device.issued_at weicht mehr als 10 Minuten ab"
	}
	if !hubcrypto.Verify(signPK, hubcrypto.DeviceCertMsg(d.PK, d.IssuedAt, d.App), d.Cert) {
		return "device.cert ungültig"
	}
	return ""
}

func identityOut(signPK, encPK []byte) map[string]any {
	return map[string]any{"sign_pk": b64(signPK), "enc_pk": b64(encPK)}
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Handle     string       `json:"handle"`
		Identity   identityJSON `json:"identity"`
		Device     deviceReq    `json:"device"`
		SetupCode  string       `json:"setup_code"`
		InviteCode string       `json:"invite_code"`
	}
	if !readJSON(w, r, 16<<10, &req) {
		return
	}
	req.Handle = strings.ToLower(strings.TrimSpace(req.Handle))
	if !reHandle.MatchString(req.Handle) {
		writeErr(w, http.StatusBadRequest, "bad_request", "handle: 2–32 Zeichen a–z, 0–9, . _ -")
		return
	}
	if len(req.Identity.SignPK) != 32 || len(req.Identity.EncPK) != 32 {
		writeErr(w, http.StatusBadRequest, "bad_request", "identity: Schlüssel müssen 32 Byte haben")
		return
	}
	if msg := req.Device.check(req.Identity.SignPK, s.now()); msg != "" {
		writeErr(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	if !s.authLimit.Allow("reg:" + clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "zu viele Versuche")
		return
	}
	n, err := s.st.CountUsers(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	reg := store.Registration{
		User:   store.User{ID: store.NewID("usr_"), Handle: req.Handle, SignPK: req.Identity.SignPK, EncPK: req.Identity.EncPK},
		Device: store.Device{ID: store.NewID("dev_"), PK: req.Device.PK, Name: req.Device.Name, Platform: req.Device.Platform, App: req.Device.App},
	}
	reg.Device.UserID = reg.User.ID
	switch {
	case n == 0:
		// Erstes Konto: nur mit Einrichtungscode, wird Server-Admin.
		norm := func(c string) string { return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(c)) }
		s.setupMu.Lock()
		code := s.setupCode
		s.setupMu.Unlock()
		if code == "" || subtle.ConstantTimeCompare([]byte(norm(req.SetupCode)), []byte(norm(code))) != 1 {
			writeErr(w, http.StatusForbidden, "forbidden", "Einrichtungscode fehlt oder falsch")
			return
		}
		reg.User.IsAdmin = true
	case req.InviteCode != "":
		h := store.HashToken(req.InviteCode)
		if _, err := s.st.CheckInvite(r.Context(), h); err != nil {
			s.storeErr(w, r, err)
			return
		}
		reg.InviteHash = h
	case s.cfg.Registration == "open":
	default:
		writeErr(w, http.StatusForbidden, "forbidden", "Registrierung nur mit Einladung")
		return
	}
	tok := hubcrypto.B64(hubcrypto.RandomBytes(32))
	reg.TokenHash = store.HashToken(tok)
	reg.TokenExp = s.now().Add(s.cfg.TokenTTL).Unix()
	fid, err := s.st.Register(r.Context(), reg)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "conflict", "Kürzel oder Gerät schon vergeben")
		return
	}
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	if reg.User.IsAdmin {
		s.setupMu.Lock()
		s.setupCode = "" // nur einmal gültig
		s.setupMu.Unlock()
		s.log.Info("Server-Admin eingerichtet", "user_id", reg.User.ID)
	}
	fams, err := s.familiesOut(r, reg.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if fid != "" {
		s.notifyFamily(r, fid)
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"user_id": reg.User.ID, "device_id": reg.Device.ID, "token": tok, "expires_at": reg.TokenExp,
		"is_admin": reg.User.IsAdmin, "families": fams,
	})
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request, se *store.Session) {
	devs, err := s.st.Devices(r.Context(), se.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]map[string]any, 0, len(devs))
	for _, d := range devs {
		out = append(out, map[string]any{
			"device_id": d.ID, "name": d.Name, "platform": d.Platform, "app": d.App,
			"created_at": d.CreatedAt, "last_seen_at": d.LastSeenAt, "current": d.ID == se.Device.ID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": se.User.ID, "handle": se.User.Handle, "identity": identityOut(se.User.SignPK, se.User.EncPK),
		"is_admin": se.User.IsAdmin, "created_at": se.User.CreatedAt, "devices": out,
	})
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request, se *store.Session) {
	s.deleteUser(w, r, se.User.ID)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, uid string) {
	fams, _ := s.st.FamiliesOf(r.Context(), uid)
	affected, err := s.st.DeleteUser(r.Context(), uid)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	for _, f := range fams {
		s.notifyFamily(r, f.ID)
	}
	s.notifyKeys(r, affected)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request, se *store.Session) {
	if err := s.st.RevokeDevice(r.Context(), se.User.ID, r.PathValue("id")); err != nil {
		s.storeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID string    `json:"user_id"`
		Device deviceReq `json:"device"`
	}
	if !readJSON(w, r, 16<<10, &req) {
		return
	}
	if !s.authLimit.Allow("enroll:" + clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "zu viele Versuche")
		return
	}
	u, err := s.st.UserByID(r.Context(), req.UserID)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	if msg := req.Device.check(u.SignPK, s.now()); msg != "" {
		writeErr(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	d := store.Device{ID: store.NewID("dev_"), UserID: u.ID, PK: req.Device.PK, Name: req.Device.Name, Platform: req.Device.Platform, App: req.Device.App}
	tok := hubcrypto.B64(hubcrypto.RandomBytes(32))
	exp := s.now().Add(s.cfg.TokenTTL).Unix()
	if err := s.st.AddDevice(r.Context(), d, store.HashToken(tok), exp); err != nil {
		if errors.Is(err, store.ErrGone) {
			writeErr(w, http.StatusForbidden, "forbidden", "Geräteschlüssel wurde widerrufen")
			return
		}
		s.storeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"device_id": d.ID, "token": tok, "expires_at": exp})
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request, se *store.Session) {
	uid := r.PathValue("id")
	ok, err := s.st.SharesWith(r.Context(), se.User.ID, uid)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "nicht gefunden")
		return
	}
	u, err := s.st.UserByID(r.Context(), uid)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": u.ID, "handle": u.Handle, "identity": identityOut(u.SignPK, u.EncPK)})
}

func (s *Server) handlePutRecovery(w http.ResponseWriter, r *http.Request, se *store.Session) {
	var req struct {
		AuthPK b64 `json:"auth_pk"`
		Bundle b64 `json:"bundle"`
	}
	if !readJSON(w, r, 16<<10, &req) {
		return
	}
	if len(req.AuthPK) != 32 || len(req.Bundle) < 28 {
		writeErr(w, http.StatusBadRequest, "bad_request", "auth_pk/bundle ungültig")
		return
	}
	if err := s.st.PutRecovery(r.Context(), se.User.ID, req.AuthPK, req.Bundle); err != nil {
		s.internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCreateLink(w http.ResponseWriter, r *http.Request, se *store.Session) {
	var req struct {
		Bundle b64 `json:"bundle"`
	}
	if !readJSON(w, r, 16<<10, &req) {
		return
	}
	if len(req.Bundle) < 28 {
		writeErr(w, http.StatusBadRequest, "bad_request", "bundle fehlt")
		return
	}
	id := "lnk_" + hex.EncodeToString(hubcrypto.RandomBytes(16))
	exp := s.now().Add(10 * time.Minute).Unix()
	if err := s.st.PutLink(r.Context(), id, se.User.ID, req.Bundle, exp); err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"link_id": id, "expires_at": exp})
}

func (s *Server) handleTakeLink(w http.ResponseWriter, r *http.Request) {
	if !s.authLimit.Allow("link:" + clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "zu viele Versuche")
		return
	}
	bundle, err := s.st.TakeLink(r.Context(), r.PathValue("id"))
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bundle": b64(bundle)})
}

func (s *Server) handleRecoveryChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Handle string `json:"handle"`
	}
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	if !s.authLimit.Allow("rec:" + clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "zu viele Versuche")
		return
	}
	// Immer eine Challenge ausgeben, damit sich Kürzel nicht ausprobieren lassen.
	ch := hubcrypto.RandomBytes(32)
	exp := s.now().Add(2 * time.Minute).Unix()
	if err := s.st.PutChallenge(r.Context(), ch, "recovery", strings.ToLower(req.Handle), exp); err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge": b64(ch), "expires_at": exp})
}

func (s *Server) handleRecoveryFetch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Handle    string `json:"handle"`
		Challenge b64    `json:"challenge"`
		Signature b64    `json:"signature"`
	}
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	handle := strings.ToLower(req.Handle)
	if err := s.st.TakeChallenge(r.Context(), req.Challenge, "recovery", handle); err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "Challenge ungültig oder abgelaufen")
		return
	}
	uid, authPK, bundle, err := s.st.Recovery(r.Context(), handle)
	if err != nil || !hubcrypto.Verify(authPK, hubcrypto.RecoveryMsg(req.Challenge), req.Signature) {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "Wiederherstellung fehlgeschlagen")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": uid, "bundle": b64(bundle)})
}
