// Paket api stellt die HTTP-Schnittstelle (Protokoll v1) bereit.
package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mai-space/app-hub/server/internal/ai"
	"github.com/mai-space/app-hub/server/internal/config"
	"github.com/mai-space/app-hub/server/internal/events"
	"github.com/mai-space/app-hub/server/internal/store"
	"github.com/mai-space/app-hub/server/pkg/hubcrypto"
)

// Version des Servers (beim Bauen per -ldflags überschreibbar).
var Version = "0.1.0"

// Protocol ist die Protokollversion.
const Protocol = 1

// Server bündelt Abhängigkeiten der Handler.
type Server struct {
	cfg       config.Config
	st        *store.Store
	hub       *events.Hub
	ai        ai.Backend
	aiLimit   *ai.Limiter
	authLimit *ai.Limiter
	log       *slog.Logger
	blobDir   string
	setupMu   sync.Mutex
	setupCode string
	now       func() time.Time
}

// Options für New.
type Options struct {
	Config    config.Config
	Store     *store.Store
	AI        ai.Backend // nil = aus Config erzeugen
	Logger    *slog.Logger
	SetupCode string // effektiver Einrichtungscode (leer = keiner nötig/gesetzt)
}

// New erzeugt den Server.
func New(o Options) (*Server, error) {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	s := &Server{
		cfg: o.Config, st: o.Store, hub: events.NewHub(), log: o.Logger,
		aiLimit:   ai.NewLimiter(o.Config.AIRatePerMin),
		authLimit: ai.NewLimiter(60),
		blobDir:   filepath.Join(o.Config.DataDir, "blobs"),
		setupCode: o.SetupCode,
		now:       time.Now,
	}
	if err := os.MkdirAll(s.blobDir, 0o700); err != nil {
		return nil, err
	}
	if o.AI != nil {
		s.ai = o.AI
	} else if o.Config.AIEnabled {
		b, err := ai.New(o.Config.AIBackend, o.Config.AIURL, o.Config.AIKey, o.Config.AITimeout)
		if err != nil {
			return nil, err
		}
		s.ai = b
	}
	return s, nil
}

// NewSetupCode erzeugt einen zufälligen Einrichtungscode.
func NewSetupCode() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return hubcrypto.FormatFingerprint(b)
}

// Handler liefert den Router.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	pub := func(p string, h http.HandlerFunc) { m.HandleFunc(p, h) }
	auth := func(p string, h authHandler) { m.HandleFunc(p, s.requireAuth(h)) }

	pub("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	pub("GET /v1/info", s.handleInfo)

	pub("POST /v1/auth/challenge", s.handleChallenge)
	pub("POST /v1/auth/token", s.handleToken)
	auth("POST /v1/auth/logout", s.handleLogout)

	pub("POST /v1/accounts", s.handleRegister)
	auth("GET /v1/account", s.handleAccount)
	auth("DELETE /v1/account", s.handleDeleteAccount)
	auth("PUT /v1/account/recovery", s.handlePutRecovery)
	auth("DELETE /v1/devices/{id}", s.handleRevokeDevice)
	pub("POST /v1/devices/enroll", s.handleEnroll)
	auth("GET /v1/users/{id}", s.handleUser)

	auth("POST /v1/links", s.handleCreateLink)
	pub("GET /v1/links/{id}", s.handleTakeLink)
	pub("POST /v1/recovery/challenge", s.handleRecoveryChallenge)
	pub("POST /v1/recovery/fetch", s.handleRecoveryFetch)

	auth("POST /v1/families", s.handleCreateFamily)
	auth("GET /v1/families", s.handleListFamilies)
	auth("GET /v1/families/{fid}", s.handleGetFamily)
	auth("DELETE /v1/families/{fid}", s.handleDeleteFamily)
	auth("DELETE /v1/families/{fid}/members/{uid}", s.handleRemoveMember)
	auth("PATCH /v1/families/{fid}/members/{uid}", s.handleSetRole)
	auth("PUT /v1/families/{fid}/settings", s.handleFamilySettings)
	auth("POST /v1/families/{fid}/invites", s.handleCreateInvite)
	auth("GET /v1/families/{fid}/invites", s.handleListInvites)
	auth("POST /v1/invites/accept", s.handleAcceptInvite)

	auth("POST /v1/spaces", s.handleCreateSpace)
	auth("GET /v1/spaces", s.handleListSpaces)
	auth("GET /v1/spaces/{sid}", s.handleGetSpace)
	auth("PATCH /v1/spaces/{sid}", s.handlePatchSpace)
	auth("DELETE /v1/spaces/{sid}", s.handleDeleteSpace)
	auth("POST /v1/spaces/{sid}/members", s.handleAddSpaceMember)
	auth("DELETE /v1/spaces/{sid}/members/{uid}", s.handleRemoveSpaceMember)
	auth("GET /v1/spaces/{sid}/keys", s.handleGetKeys)
	auth("POST /v1/spaces/{sid}/keys", s.handleAddKeys)
	auth("POST /v1/spaces/{sid}/rotate", s.handleRotate)
	auth("POST /v1/spaces/{sid}/push", s.handlePush)
	auth("GET /v1/spaces/{sid}/changes", s.handleChanges)
	auth("PUT /v1/spaces/{sid}/blobs/{bid}", s.handlePutBlob)
	auth("GET /v1/spaces/{sid}/blobs/{bid}", s.handleGetBlob)
	auth("DELETE /v1/spaces/{sid}/blobs/{bid}", s.handleDeleteBlob)
	auth("GET /v1/events", s.handleEvents)

	auth("GET /v1/ai", s.handleAIInfo)
	auth("POST /v1/ai/chat", s.handleAIChat)

	auth("GET /v1/admin/users", s.admin(s.handleAdminUsers))
	auth("DELETE /v1/admin/users/{uid}", s.admin(s.handleAdminDeleteUser))
	auth("POST /v1/admin/invites", s.admin(s.handleAdminInvite))
	auth("GET /v1/admin/stats", s.admin(s.handleAdminStats))

	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not_found", "unbekannter Pfad")
	})
	return s.recoverer(m)
}

// Maintenance räumt regelmäßig auf, bis ctx endet.
func (s *Server) Maintenance(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		if err := s.st.Cleanup(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("aufräumen fehlgeschlagen", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) recoverer(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("panic", "path", r.URL.Path, "err", fmt.Sprint(v))
				writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
			}
		}()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		h.ServeHTTP(w, r)
	})
}

// --- Hilfen ---

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Extra   map[string]any
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeErrExtra(w, status, code, msg, nil)
}

func writeErrExtra(w http.ResponseWriter, status int, code, msg string, extra map[string]any) {
	e := map[string]any{"code": code, "message": msg}
	for k, v := range extra {
		e[k] = v
	}
	writeJSON(w, status, map[string]any{"error": e})
}

func (s *Server) internal(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("fehler", "path", r.URL.Path, "err", err)
	writeErr(w, http.StatusInternalServerError, "internal", "interner Fehler")
}

// storeErr übersetzt Store-Fehler in HTTP-Antworten.
func (s *Server) storeErr(w http.ResponseWriter, r *http.Request, err error) {
	var ex *store.ExistsError
	switch {
	case errors.As(err, &ex):
		writeErrExtra(w, http.StatusConflict, "conflict", "existiert bereits", map[string]any{"existing_space_id": ex.SpaceID})
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "nicht gefunden")
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "conflict", "Konflikt")
	case errors.Is(err, store.ErrGone):
		writeErr(w, http.StatusGone, "gone", "abgelaufen oder verbraucht")
	case errors.Is(err, store.ErrStaleEpoch):
		writeErr(w, http.StatusConflict, "conflict", "stale_epoch: Schlüssel-Epoche veraltet")
	default:
		s.internal(w, r, err)
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "Anfrage zu groß")
		} else {
			writeErr(w, http.StatusBadRequest, "bad_request", "ungültiges JSON: "+err.Error())
		}
		return false
	}
	return true
}

// b64 ist ein base64url-Feld (ohne Auffüllung) in JSON.
type b64 []byte

func (b b64) MarshalJSON() ([]byte, error) {
	if b == nil {
		return []byte("null"), nil
	}
	return json.Marshal(hubcrypto.B64(b))
}

func (b *b64) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*b = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	v, err := hubcrypto.UnB64(s)
	if err != nil {
		return fmt.Errorf("kein base64url: %w", err)
	}
	*b = v
	return nil
}

var (
	reHandle = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)
	reApp    = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
	reSpace  = regexp.MustCompile(`^spc_[0-9a-f]{32}$`)
	reBlob   = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	reRecord = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

func validApp(app string) bool { return reApp.MatchString(app) }

func clientIP(r *http.Request) string {
	if i := strings.LastIndex(r.RemoteAddr, ":"); i > 0 {
		return r.RemoteAddr[:i]
	}
	return r.RemoteAddr
}
