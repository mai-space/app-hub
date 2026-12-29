package api

import (
	"net/http"
	"slices"

	"github.com/mai-space/app-hub/server/internal/events"
	"github.com/mai-space/app-hub/server/internal/store"
	"github.com/mai-space/app-hub/server/pkg/hubcrypto"
)

func familyOut(f store.Family, me string) map[string]any {
	members := make([]map[string]any, 0, len(f.Members))
	for _, m := range f.Members {
		members = append(members, map[string]any{
			"user_id": m.UserID, "handle": m.Handle, "role": m.Role,
			"identity": identityOut(m.SignPK, m.EncPK), "joined_at": m.JoinedAt,
		})
	}
	return map[string]any{
		"family_id": f.ID, "created_at": f.CreatedAt, "role": f.Role(me),
		"settings": map[string]any{"ai_apps": f.AIApps}, "members": members,
	}
}

func (s *Server) familiesOut(r *http.Request, uid string) ([]map[string]any, error) {
	fams, err := s.st.FamiliesOf(r.Context(), uid)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(fams))
	for _, f := range fams {
		out = append(out, familyOut(f, uid))
	}
	return out, nil
}

// loadFamily lädt eine Familie und prüft die Mitgliedschaft (needAdmin: Rolle admin).
func (s *Server) loadFamily(w http.ResponseWriter, r *http.Request, se *store.Session, needAdmin bool) (store.Family, bool) {
	f, err := s.st.Family(r.Context(), r.PathValue("fid"))
	if err != nil {
		s.storeErr(w, r, err)
		return f, false
	}
	role := f.Role(se.User.ID)
	if role == "" {
		writeErr(w, http.StatusNotFound, "not_found", "nicht gefunden")
		return f, false
	}
	if needAdmin && role != "admin" {
		writeErr(w, http.StatusForbidden, "forbidden", "nur für Familien-Admins")
		return f, false
	}
	return f, true
}

func memberIDs(f store.Family) []string {
	ids := make([]string, 0, len(f.Members))
	for _, m := range f.Members {
		ids = append(ids, m.UserID)
	}
	return ids
}

func (s *Server) notifyFamily(r *http.Request, fid string) {
	f, err := s.st.Family(r.Context(), fid)
	if err != nil {
		return
	}
	s.hub.Publish(memberIDs(f), events.Event{Type: "family", Data: map[string]any{"family_id": fid}})
}

func (s *Server) handleCreateFamily(w http.ResponseWriter, r *http.Request, se *store.Session) {
	id := store.NewID("fam_")
	if err := s.st.CreateFamily(r.Context(), id, se.User.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	f, err := s.st.Family(r.Context(), id)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, familyOut(f, se.User.ID))
}

func (s *Server) handleListFamilies(w http.ResponseWriter, r *http.Request, se *store.Session) {
	out, err := s.familiesOut(r, se.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"families": out})
}

func (s *Server) handleGetFamily(w http.ResponseWriter, r *http.Request, se *store.Session) {
	if f, ok := s.loadFamily(w, r, se, false); ok {
		writeJSON(w, http.StatusOK, familyOut(f, se.User.ID))
	}
}

func (s *Server) handleDeleteFamily(w http.ResponseWriter, r *http.Request, se *store.Session) {
	f, ok := s.loadFamily(w, r, se, true)
	if !ok {
		return
	}
	if err := s.st.DeleteFamily(r.Context(), f.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.hub.Publish(memberIDs(f), events.Event{Type: "family", Data: map[string]any{"family_id": f.ID}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request, se *store.Session) {
	uid := r.PathValue("uid")
	f, ok := s.loadFamily(w, r, se, uid != se.User.ID)
	if !ok {
		return
	}
	affected, err := s.st.RemoveFamilyMember(r.Context(), f.ID, uid)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	s.hub.Publish(memberIDs(f), events.Event{Type: "family", Data: map[string]any{"family_id": f.ID}})
	s.notifyKeys(r, affected)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetRole(w http.ResponseWriter, r *http.Request, se *store.Session) {
	f, ok := s.loadFamily(w, r, se, true)
	if !ok {
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	if req.Role != "admin" && req.Role != "member" {
		writeErr(w, http.StatusBadRequest, "bad_request", "role: admin oder member")
		return
	}
	if err := s.st.SetRole(r.Context(), f.ID, r.PathValue("uid"), req.Role); err != nil {
		s.storeErr(w, r, err)
		return
	}
	s.notifyFamily(r, f.ID)
	f, _ = s.st.Family(r.Context(), f.ID)
	writeJSON(w, http.StatusOK, familyOut(f, se.User.ID))
}

func (s *Server) handleFamilySettings(w http.ResponseWriter, r *http.Request, se *store.Session) {
	f, ok := s.loadFamily(w, r, se, true)
	if !ok {
		return
	}
	var req struct {
		AIApps []string `json:"ai_apps"`
	}
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	apps := []string{}
	for _, a := range req.AIApps {
		if (a == "*" || validApp(a)) && !slices.Contains(apps, a) {
			apps = append(apps, a)
		}
	}
	if err := s.st.SetFamilyAIApps(r.Context(), f.ID, apps); err != nil {
		s.internal(w, r, err)
		return
	}
	s.notifyFamily(r, f.ID)
	f.AIApps = apps
	writeJSON(w, http.StatusOK, familyOut(f, se.User.ID))
}

type inviteReq struct {
	Role     string `json:"role"`
	MaxUses  int    `json:"max_uses"`
	TTLHours int    `json:"ttl_hours"`
}

func (s *Server) createInvite(w http.ResponseWriter, r *http.Request, se *store.Session, familyID string) {
	var req inviteReq
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	if req.Role == "" {
		req.Role = "member"
	}
	if req.Role != "admin" && req.Role != "member" {
		writeErr(w, http.StatusBadRequest, "bad_request", "role: admin oder member")
		return
	}
	req.MaxUses = min(max(req.MaxUses, 1), 50)
	if req.TTLHours <= 0 {
		req.TTLHours = 72
	}
	req.TTLHours = min(req.TTLHours, 24*30)
	code := hubcrypto.B64(hubcrypto.RandomBytes(16))
	exp := s.now().Unix() + int64(req.TTLHours)*3600
	if err := s.st.PutInvite(r.Context(), store.HashToken(code), code[:4], familyID, req.Role, req.MaxUses, se.User.ID, exp); err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"code": code, "expires_at": exp, "role": req.Role, "max_uses": req.MaxUses})
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request, se *store.Session) {
	if f, ok := s.loadFamily(w, r, se, true); ok {
		s.createInvite(w, r, se, f.ID)
	}
}

func (s *Server) handleListInvites(w http.ResponseWriter, r *http.Request, se *store.Session) {
	f, ok := s.loadFamily(w, r, se, true)
	if !ok {
		return
	}
	inv, err := s.st.Invites(r.Context(), f.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]map[string]any, 0, len(inv))
	for _, i := range inv {
		out = append(out, map[string]any{"code_hint": i.Hint, "role": i.Role, "uses": i.Uses, "max_uses": i.MaxUses, "expires_at": i.ExpiresAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": out})
}

func (s *Server) handleAcceptInvite(w http.ResponseWriter, r *http.Request, se *store.Session) {
	var req struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	fid, err := s.st.AcceptInvite(r.Context(), store.HashToken(req.Code), se.User.ID)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	s.notifyFamily(r, fid)
	f, err := s.st.Family(r.Context(), fid)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	// Neue Mitglieder brauchen Wraps für die Familien-Spaces.
	if sp, err := s.st.SpacesOf(r.Context(), se.User.ID, ""); err == nil {
		var ids []string
		for _, x := range sp {
			if x.FamilyID == fid {
				ids = append(ids, x.ID)
			}
		}
		s.notifyKeys(r, ids)
	}
	writeJSON(w, http.StatusOK, familyOut(f, se.User.ID))
}
