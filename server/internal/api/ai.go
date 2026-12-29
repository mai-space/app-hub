package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/mai-space/app-hub/server/internal/ai"
	"github.com/mai-space/app-hub/server/internal/store"
)

// aiAllowed: App vom Server zugelassen und in einer Familie des Kontos
// freigegeben (familyID "" = irgendeine).
func (s *Server) aiAllowed(r *http.Request, se *store.Session, app, familyID string) (bool, error) {
	if s.ai == nil || !s.cfg.AIAppAllowed(app) {
		return false, nil
	}
	fams, err := s.st.FamiliesOf(r.Context(), se.User.ID)
	if err != nil {
		return false, err
	}
	for _, f := range fams {
		if familyID != "" && f.ID != familyID {
			continue
		}
		if slices.Contains(f.AIApps, app) || slices.Contains(f.AIApps, "*") {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) handleAIInfo(w http.ResponseWriter, r *http.Request, se *store.Session) {
	if s.ai == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "models": []any{}, "allowed": false})
		return
	}
	app := se.Device.App
	if q := r.URL.Query().Get("app"); q != "" && appAllowed(se, q) {
		app = q
	}
	allowed, err := s.aiAllowed(r, se, app, "")
	if err != nil {
		s.internal(w, r, err)
		return
	}
	models := make([]map[string]any, 0, len(s.cfg.AIModels))
	for _, m := range s.cfg.AIModels {
		models = append(models, map[string]any{"id": m, "vision": s.cfg.AIVision})
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "default_model": s.cfg.AIModel, "models": models, "allowed": allowed})
}

func (s *Server) handleAIChat(w http.ResponseWriter, r *http.Request, se *store.Session) {
	if s.ai == nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "KI ist auf diesem Server abgeschaltet")
		return
	}
	var req struct {
		App      string          `json:"app"`
		FamilyID string          `json:"family_id"`
		Model    string          `json:"model"`
		Messages []ai.Message    `json:"messages"`
		Format   json.RawMessage `json:"format"`
		Stream   bool            `json:"stream"`
		Options  struct {
			Temperature *float64 `json:"temperature"`
			MaxTokens   int      `json:"max_tokens"`
		} `json:"options"`
	}
	if !readJSON(w, r, 32<<20, &req) {
		return
	}
	if req.Stream {
		writeErr(w, http.StatusBadRequest, "bad_request", "stream wird in v1 nicht unterstützt")
		return
	}
	if !validApp(req.App) || !appAllowed(se, req.App) || req.App == "hub" {
		writeErr(w, http.StatusForbidden, "forbidden", "app muss die App dieses Geräts sein")
		return
	}
	if len(req.Messages) == 0 {
		writeErr(w, http.StatusBadRequest, "bad_request", "messages fehlt")
		return
	}
	for _, m := range req.Messages {
		if m.Role != "system" && m.Role != "user" && m.Role != "assistant" {
			writeErr(w, http.StatusBadRequest, "bad_request", "role: system, user oder assistant")
			return
		}
		if len(m.Images) > 0 && !s.cfg.AIVision {
			writeErr(w, http.StatusBadRequest, "bad_request", "Modell unterstützt keine Bilder")
			return
		}
	}
	if req.Model == "" {
		req.Model = s.cfg.AIModel
	}
	if !slices.Contains(s.cfg.AIModels, req.Model) {
		writeErr(w, http.StatusBadRequest, "bad_request", "unbekanntes Modell")
		return
	}
	allowed, err := s.aiAllowed(r, se, req.App, req.FamilyID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !allowed {
		writeErr(w, http.StatusForbidden, "forbidden", "KI ist für diese App nicht freigegeben (Familien-Einstellungen)")
		return
	}
	if !s.aiLimit.Allow(se.User.ID) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "zu viele KI-Anfragen, bitte kurz warten")
		return
	}
	// Lange Laufzeit erlauben (CPU-Inferenz).
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.cfg.AITimeout + time.Minute))
	start := time.Now()
	resp, err := s.ai.Chat(r.Context(), ai.Request{
		Model: req.Model, Messages: req.Messages, Format: req.Format,
		Temperature: req.Options.Temperature, MaxTokens: req.Options.MaxTokens,
	})
	if err != nil {
		// Nur den Fehler, nie den Inhalt protokollieren.
		s.log.Warn("KI-Anfrage fehlgeschlagen", "app", req.App, "err", err)
		if errors.Is(err, ai.ErrUnavailable) {
			writeErr(w, http.StatusServiceUnavailable, "unavailable", "KI-Modell nicht erreichbar")
			return
		}
		writeErr(w, http.StatusBadGateway, "unavailable", "ungültige Antwort des KI-Modells")
		return
	}
	_ = s.st.AddAIUsage(r.Context(), se.User.ID, req.App, resp.PromptTokens, resp.CompletionTokens)
	if resp.Model == "" {
		resp.Model = req.Model
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"model":       resp.Model,
		"message":     map[string]any{"role": "assistant", "content": resp.Content},
		"usage":       map[string]any{"prompt_tokens": resp.PromptTokens, "completion_tokens": resp.CompletionTokens},
		"duration_ms": time.Since(start).Milliseconds(),
	})
}
