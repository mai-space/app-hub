package api

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/mai-space/app-hub/server/internal/store"
	"github.com/mai-space/app-hub/server/pkg/hubcrypto"
)

type authHandler func(w http.ResponseWriter, r *http.Request, se *store.Session)

type ctxKey struct{}

// requireAuth prüft den Bearer-Token.
func (s *Server) requireAuth(h authHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || tok == "" {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "Anmeldung fehlt")
			return
		}
		se, err := s.st.SessionByToken(r.Context(), store.HashToken(tok))
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "Token ungültig oder abgelaufen")
			return
		}
		if err != nil {
			s.internal(w, r, err)
			return
		}
		_ = s.st.TouchDevice(r.Context(), se.Device.ID)
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, tok)), &se)
	}
}

func (s *Server) admin(h authHandler) authHandler {
	return func(w http.ResponseWriter, r *http.Request, se *store.Session) {
		if !se.User.IsAdmin {
			writeErr(w, http.StatusForbidden, "forbidden", "nur für Server-Admins")
			return
		}
		h(w, r, se)
	}
}

// appAllowed: App-Bindung des Tokens (Protokoll § 5).
func appAllowed(se *store.Session, app string) bool {
	return se.Device.App == "*" || app == "hub" || se.Device.App == app
}

func (s *Server) newToken(ctx context.Context, deviceID string) (string, int64, error) {
	tok := hubcrypto.B64(hubcrypto.RandomBytes(32))
	exp := s.now().Add(s.cfg.TokenTTL).Unix()
	return tok, exp, s.st.PutToken(ctx, store.HashToken(tok), deviceID, exp)
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	n, err := s.st.CountUsers(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"server": "mai-hub", "version": Version, "protocol": Protocol,
		"crypto":       []string{hubcrypto.Suite},
		"registration": s.cfg.Registration,
		"needs_setup":  n == 0,
		"ai":           map[string]any{"enabled": s.ai != nil},
		"limits": map[string]any{
			"record_bytes": s.cfg.RecordBytes, "batch": s.cfg.Batch, "blob_bytes": s.cfg.MaxBlobBytes,
		},
	})
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DevicePK b64 `json:"device_pk"`
	}
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	if len(req.DevicePK) != 32 {
		writeErr(w, http.StatusBadRequest, "bad_request", "device_pk muss 32 Byte haben")
		return
	}
	if !s.authLimit.Allow("ch:" + clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "zu viele Anmeldeversuche")
		return
	}
	ch := hubcrypto.RandomBytes(32)
	exp := s.now().Add(2 * time.Minute).Unix()
	if err := s.st.PutChallenge(r.Context(), ch, "auth", hex.EncodeToString(req.DevicePK), exp); err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge": b64(ch), "expires_at": exp})
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DevicePK  b64 `json:"device_pk"`
		Challenge b64 `json:"challenge"`
		Signature b64 `json:"signature"`
	}
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	if err := s.st.TakeChallenge(r.Context(), req.Challenge, "auth", hex.EncodeToString(req.DevicePK)); err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "Challenge ungültig oder abgelaufen")
		return
	}
	if !hubcrypto.Verify(req.DevicePK, hubcrypto.AuthMsg(req.Challenge), req.Signature) {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "Signatur ungültig")
		return
	}
	d, err := s.st.DeviceByPK(r.Context(), req.DevicePK)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "Gerät unbekannt oder widerrufen")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	tok, exp, err := s.newToken(r.Context(), d.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "expires_at": exp, "user_id": d.UserID, "device_id": d.ID, "app": d.App})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, se *store.Session) {
	tok, _ := r.Context().Value(ctxKey{}).(string)
	if err := s.st.DeleteToken(r.Context(), store.HashToken(tok)); err != nil {
		s.internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
