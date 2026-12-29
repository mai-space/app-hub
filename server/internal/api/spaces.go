package api

import (
	"net/http"
	"slices"

	"github.com/mai-space/app-hub/server/internal/events"
	"github.com/mai-space/app-hub/server/internal/store"
	"github.com/mai-space/app-hub/server/pkg/hubcrypto"
)

type wrapJSON struct {
	UserID    string `json:"user_id"`
	Epoch     int    `json:"epoch"`
	Wrapped   b64    `json:"wrapped"`
	SignerID  string `json:"signer_id"`
	Signature b64    `json:"signature"`
}

func wrapOut(w store.Wrap) wrapJSON {
	return wrapJSON{UserID: w.UserID, Epoch: w.Epoch, Wrapped: w.Wrapped, SignerID: w.SignerID, Signature: w.Signature}
}

// checkWraps prüft Wraps des angemeldeten Kontos für die Empfänger in allowed.
func checkWraps(se *store.Session, spaceID string, in []wrapJSON, allowed []string, minEpoch, maxEpoch int) ([]store.Wrap, string) {
	out := make([]store.Wrap, 0, len(in))
	for _, w := range in {
		if w.SignerID != se.User.ID {
			return nil, "wraps: signer_id muss das eigene Konto sein"
		}
		if !slices.Contains(allowed, w.UserID) {
			return nil, "wraps: Empfänger " + w.UserID + " ist kein Mitglied"
		}
		if w.Epoch < minEpoch || w.Epoch > maxEpoch {
			return nil, "wraps: Epoche außerhalb des erlaubten Bereichs"
		}
		if len(w.Wrapped) != 32+12+32+16 {
			return nil, "wraps: wrapped hat falsche Länge"
		}
		ctx := hubcrypto.SpaceKeyContext(spaceID, w.Epoch, w.UserID)
		if !hubcrypto.Verify(se.User.SignPK, hubcrypto.WrapSigMsg(ctx, w.Wrapped), w.Signature) {
			return nil, "wraps: Signatur ungültig"
		}
		out = append(out, store.Wrap{SpaceID: spaceID, Epoch: w.Epoch, UserID: w.UserID, SignerID: w.SignerID, Wrapped: w.Wrapped, Signature: w.Signature})
	}
	return out, ""
}

func (s *Server) spaceOut(r *http.Request, sp store.Space) (map[string]any, error) {
	members, err := s.st.SpaceMembers(r.Context(), sp.ID)
	if err != nil {
		return nil, err
	}
	missing, err := s.st.MissingWraps(r.Context(), sp)
	if err != nil {
		return nil, err
	}
	ms := make([]map[string]any, 0, len(members))
	for _, m := range members {
		ms = append(ms, map[string]any{"user_id": m.UserID, "handle": m.Handle})
	}
	var fid any
	if sp.FamilyID != "" {
		fid = sp.FamilyID
	}
	var meta any
	if sp.Meta != nil {
		meta = b64(sp.Meta)
	}
	return map[string]any{
		"space_id": sp.ID, "app": sp.App, "kind": sp.Kind, "family_id": fid, "owner_id": sp.OwnerID,
		"created_at": sp.CreatedAt, "epoch": sp.Epoch, "seq": sp.Seq, "meta": meta,
		"members": ms, "missing_wraps": missing, "rotation_needed": sp.RotationNeeded,
	}, nil
}

// loadSpace lädt einen Space und prüft Mitgliedschaft und App-Bindung.
func (s *Server) loadSpace(w http.ResponseWriter, r *http.Request, se *store.Session) (store.Space, bool) {
	id := r.PathValue("sid")
	sp, err := s.st.Space(r.Context(), id)
	if err != nil {
		s.storeErr(w, r, err)
		return sp, false
	}
	ok, err := s.st.IsMember(r.Context(), id, se.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return sp, false
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "nicht gefunden")
		return sp, false
	}
	if !appAllowed(se, sp.App) {
		writeErr(w, http.StatusForbidden, "forbidden", "dieses Gerät darf nur auf seine eigene App zugreifen")
		return sp, false
	}
	return sp, true
}

func (s *Server) spaceMemberIDs(r *http.Request, id string) []string {
	ms, err := s.st.SpaceMembers(r.Context(), id)
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(ms))
	for _, m := range ms {
		ids = append(ids, m.UserID)
	}
	return ids
}

// notifyKeys meldet geänderte Schlüssel/Mitglieder an alle Mitglieder.
func (s *Server) notifyKeys(r *http.Request, spaceIDs []string) {
	for _, id := range spaceIDs {
		sp, err := s.st.Space(r.Context(), id)
		if err != nil {
			continue
		}
		s.hub.Publish(s.spaceMemberIDs(r, id), events.Event{Type: "keys", App: sp.App, Data: map[string]any{"space_id": id}})
	}
}

func (s *Server) handleCreateSpace(w http.ResponseWriter, r *http.Request, se *store.Session) {
	var req struct {
		SpaceID  string     `json:"space_id"`
		App      string     `json:"app"`
		Kind     string     `json:"kind"`
		FamilyID string     `json:"family_id"`
		Members  []string   `json:"members"`
		Wraps    []wrapJSON `json:"wraps"`
		Meta     b64        `json:"meta"`
	}
	if !readJSON(w, r, 256<<10, &req) {
		return
	}
	if !reSpace.MatchString(req.SpaceID) {
		writeErr(w, http.StatusBadRequest, "bad_request", "space_id: spc_ + 32 Hex")
		return
	}
	if !validApp(req.App) {
		writeErr(w, http.StatusBadRequest, "bad_request", "app ungültig")
		return
	}
	if !appAllowed(se, req.App) {
		writeErr(w, http.StatusForbidden, "forbidden", "dieses Gerät darf nur Spaces seiner App anlegen")
		return
	}
	if len(req.Meta) > 64<<10 {
		writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "meta zu groß")
		return
	}
	me := se.User.ID
	var members, stored []string
	switch req.Kind {
	case "personal":
		if req.FamilyID != "" {
			writeErr(w, http.StatusBadRequest, "bad_request", "personal: ohne family_id")
			return
		}
		members, stored = []string{me}, []string{me}
	case "family":
		f, err := s.st.Family(r.Context(), req.FamilyID)
		if err != nil || f.Role(me) == "" {
			writeErr(w, http.StatusNotFound, "not_found", "Familie nicht gefunden")
			return
		}
		members = memberIDs(f)
	case "shared":
		members = []string{me}
		for _, m := range req.Members {
			if !slices.Contains(members, m) {
				members = append(members, m)
			}
		}
		var fam *store.Family
		if req.FamilyID != "" {
			f, err := s.st.Family(r.Context(), req.FamilyID)
			if err != nil || f.Role(me) == "" {
				writeErr(w, http.StatusNotFound, "not_found", "Familie nicht gefunden")
				return
			}
			fam = &f
		}
		for _, m := range members {
			ok := fam != nil && fam.Role(m) != ""
			if fam == nil {
				var err error
				if ok, err = s.st.SharesWith(r.Context(), me, m); err != nil {
					s.internal(w, r, err)
					return
				}
			}
			if !ok {
				writeErr(w, http.StatusBadRequest, "bad_request", "members: "+m+" ist nicht in deiner Familie")
				return
			}
		}
		stored = members
	default:
		writeErr(w, http.StatusBadRequest, "bad_request", "kind: personal, family oder shared")
		return
	}
	wraps, msg := checkWraps(se, req.SpaceID, req.Wraps, members, 1, 1)
	if msg == "" && !slices.ContainsFunc(wraps, func(w store.Wrap) bool { return w.UserID == me }) {
		msg = "wraps: muss einen Wrap für den Ersteller enthalten"
	}
	if msg != "" {
		writeErr(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	sp := store.Space{ID: req.SpaceID, App: req.App, Kind: req.Kind, FamilyID: req.FamilyID, OwnerID: me, Meta: req.Meta}
	if err := s.st.CreateSpace(r.Context(), sp, stored, wraps); err != nil {
		s.storeErr(w, r, err)
		return
	}
	sp, err := s.st.Space(r.Context(), sp.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out, err := s.spaceOut(r, sp)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.hub.Publish(members, events.Event{Type: "keys", App: sp.App, Data: map[string]any{"space_id": sp.ID}})
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleListSpaces(w http.ResponseWriter, r *http.Request, se *store.Session) {
	app := r.URL.Query().Get("app")
	if app != "" && !appAllowed(se, app) {
		writeErr(w, http.StatusForbidden, "forbidden", "dieses Gerät darf nur auf seine eigene App zugreifen")
		return
	}
	sps, err := s.st.SpacesOf(r.Context(), se.User.ID, app)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]map[string]any, 0, len(sps))
	for _, sp := range sps {
		if !appAllowed(se, sp.App) {
			continue
		}
		o, err := s.spaceOut(r, sp)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		out = append(out, o)
	}
	writeJSON(w, http.StatusOK, map[string]any{"spaces": out})
}

func (s *Server) handleGetSpace(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	out, err := s.spaceOut(r, sp)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePatchSpace(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	var req struct {
		Meta b64 `json:"meta"`
	}
	if !readJSON(w, r, 96<<10, &req) {
		return
	}
	if len(req.Meta) > 64<<10 {
		writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "meta zu groß")
		return
	}
	if err := s.st.SetMeta(r.Context(), sp.ID, req.Meta); err != nil {
		s.internal(w, r, err)
		return
	}
	s.notifyKeys(r, []string{sp.ID})
	sp.Meta = req.Meta
	out, err := s.spaceOut(r, sp)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteSpace(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	allowed := sp.OwnerID == se.User.ID
	if sp.Kind == "family" {
		f, err := s.st.Family(r.Context(), sp.FamilyID)
		allowed = err == nil && f.Role(se.User.ID) == "admin"
	}
	if !allowed {
		writeErr(w, http.StatusForbidden, "forbidden", "nur Besitzer bzw. Familien-Admin")
		return
	}
	members := s.spaceMemberIDs(r, sp.ID)
	if err := s.st.DeleteSpace(r.Context(), sp.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.removeBlobDir(sp.ID)
	s.hub.Publish(members, events.Event{Type: "keys", App: sp.App, Data: map[string]any{"space_id": sp.ID}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAddSpaceMember(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	if sp.Kind != "shared" || sp.OwnerID != se.User.ID {
		writeErr(w, http.StatusForbidden, "forbidden", "nur der Besitzer eines geteilten Space")
		return
	}
	var req struct {
		UserID string `json:"user_id"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	var ok2 bool
	if sp.FamilyID != "" {
		f, err := s.st.Family(r.Context(), sp.FamilyID)
		ok2 = err == nil && f.Role(req.UserID) != ""
	} else {
		ok2, _ = s.st.SharesWith(r.Context(), se.User.ID, req.UserID)
	}
	if !ok2 {
		writeErr(w, http.StatusBadRequest, "bad_request", "Konto ist nicht in deiner Familie")
		return
	}
	if err := s.st.AddSpaceMember(r.Context(), sp.ID, req.UserID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.notifyKeys(r, []string{sp.ID})
	out, err := s.spaceOut(r, sp)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRemoveSpaceMember(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	uid := r.PathValue("uid")
	if sp.Kind != "shared" || (sp.OwnerID != se.User.ID && uid != se.User.ID) {
		writeErr(w, http.StatusForbidden, "forbidden", "nur Besitzer eines geteilten Space oder man selbst")
		return
	}
	members := s.spaceMemberIDs(r, sp.ID)
	if err := s.st.RemoveSpaceMember(r.Context(), sp.ID, uid); err != nil {
		s.storeErr(w, r, err)
		return
	}
	s.hub.Publish(members, events.Event{Type: "keys", App: sp.App, Data: map[string]any{"space_id": sp.ID}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetKeys(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	ws, err := s.st.WrapsFor(r.Context(), sp.ID, se.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]wrapJSON, 0, len(ws))
	for _, x := range ws {
		out = append(out, wrapOut(x))
	}
	writeJSON(w, http.StatusOK, map[string]any{"wraps": out})
}

func (s *Server) handleAddKeys(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	var req struct {
		Wraps []wrapJSON `json:"wraps"`
	}
	if !readJSON(w, r, 1<<20, &req) {
		return
	}
	members := s.spaceMemberIDs(r, sp.ID)
	wraps, msg := checkWraps(se, sp.ID, req.Wraps, members, 1, sp.Epoch)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	if err := s.st.AddWraps(r.Context(), wraps); err != nil {
		s.internal(w, r, err)
		return
	}
	var recipients []string
	for _, x := range wraps {
		if !slices.Contains(recipients, x.UserID) {
			recipients = append(recipients, x.UserID)
		}
	}
	s.hub.Publish(recipients, events.Event{Type: "keys", App: sp.App, Data: map[string]any{"space_id": sp.ID}})
	out, err := s.spaceOut(r, sp)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	var req struct {
		Epoch int        `json:"epoch"`
		Wraps []wrapJSON `json:"wraps"`
	}
	if !readJSON(w, r, 1<<20, &req) {
		return
	}
	if req.Epoch != sp.Epoch+1 {
		writeErr(w, http.StatusConflict, "conflict", "stale_epoch: epoch muss aktuelle Epoche + 1 sein")
		return
	}
	members := s.spaceMemberIDs(r, sp.ID)
	wraps, msg := checkWraps(se, sp.ID, req.Wraps, members, req.Epoch, req.Epoch)
	if msg == "" {
		for _, m := range members {
			if !slices.ContainsFunc(wraps, func(w store.Wrap) bool { return w.UserID == m }) {
				msg = "wraps: Wrap fehlt für Mitglied " + m
				break
			}
		}
	}
	if msg != "" {
		writeErr(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	if err := s.st.Rotate(r.Context(), sp.ID, sp.Epoch, wraps); err != nil {
		s.storeErr(w, r, err)
		return
	}
	s.hub.Publish(members, events.Event{Type: "keys", App: sp.App, Data: map[string]any{"space_id": sp.ID}})
	sp, _ = s.st.Space(r.Context(), sp.ID)
	out, err := s.spaceOut(r, sp)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
