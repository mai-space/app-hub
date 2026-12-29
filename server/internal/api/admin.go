package api

import (
	"net/http"

	"github.com/mai-space/app-hub/server/internal/store"
)

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request, se *store.Session) {
	users, counts, err := s.st.ListUsers(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]map[string]any, 0, len(users))
	for _, u := range users {
		out = append(out, map[string]any{"user_id": u.ID, "handle": u.Handle, "is_admin": u.IsAdmin, "created_at": u.CreatedAt, "devices": counts[u.ID]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, se *store.Session) {
	s.deleteUser(w, r, r.PathValue("uid"))
}

func (s *Server) handleAdminInvite(w http.ResponseWriter, r *http.Request, se *store.Session) {
	s.createInvite(w, r, se, "")
}

func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request, se *store.Session) {
	st, err := s.st.Stats(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users": st.Users, "families": st.Families, "spaces": st.Spaces, "records": st.Records,
		"blob_bytes": st.BlobBytes, "ai_requests": st.AIRequests,
	})
}
