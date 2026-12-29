package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/mai-space/app-hub/server/internal/events"
	"github.com/mai-space/app-hub/server/internal/store"
)

type recordJSON struct {
	ID         string `json:"id"`
	Rev        int64  `json:"rev"`
	Epoch      int    `json:"epoch"`
	Deleted    bool   `json:"deleted"`
	Ciphertext b64    `json:"ciphertext"`
	UpdatedAt  int64  `json:"updated_at"`
}

func recordOut(r store.Record) recordJSON {
	return recordJSON{ID: r.ID, Rev: r.Rev, Epoch: r.Epoch, Deleted: r.Deleted, Ciphertext: r.Ciphertext, UpdatedAt: r.UpdatedAt}
}

func (s *Server) handlePush(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	var req struct {
		Changes []struct {
			ID         string `json:"id"`
			BaseRev    int64  `json:"base_rev"`
			Epoch      int    `json:"epoch"`
			Deleted    bool   `json:"deleted"`
			Ciphertext b64    `json:"ciphertext"`
		} `json:"changes"`
	}
	// Base64 bläht um 4/3 auf; großzügige Obergrenze für den ganzen Stapel.
	if !readJSON(w, r, int64(s.cfg.RecordBytes)*int64(s.cfg.Batch)*4/3+(1<<20), &req) {
		return
	}
	if len(req.Changes) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"seq": sp.Seq, "results": []any{}})
		return
	}
	if len(req.Changes) > s.cfg.Batch {
		writeErr(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("höchstens %d Änderungen je Stapel", s.cfg.Batch))
		return
	}
	changes := make([]store.Change, 0, len(req.Changes))
	seen := map[string]bool{}
	for _, c := range req.Changes {
		if !reRecord.MatchString(c.ID) {
			writeErr(w, http.StatusBadRequest, "bad_request", "id ungültig")
			return
		}
		if seen[c.ID] {
			writeErr(w, http.StatusBadRequest, "bad_request", "id doppelt im Stapel: "+c.ID)
			return
		}
		seen[c.ID] = true
		if len(c.Ciphertext) < 28 {
			writeErr(w, http.StatusBadRequest, "bad_request", "ciphertext fehlt")
			return
		}
		if len(c.Ciphertext) > s.cfg.RecordBytes {
			writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "Datensatz zu groß; Blobs verwenden")
			return
		}
		changes = append(changes, store.Change{ID: c.ID, BaseRev: c.BaseRev, Epoch: c.Epoch, Deleted: c.Deleted, Ciphertext: c.Ciphertext})
	}
	results, seq, err := s.st.Push(r.Context(), sp.ID, changes)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	out := make([]map[string]any, 0, len(results))
	accepted := false
	for _, res := range results {
		switch {
		case res.OK:
			accepted = true
			out = append(out, map[string]any{"id": res.ID, "status": "ok", "rev": res.Rev})
		case res.Current != nil:
			out = append(out, map[string]any{"id": res.ID, "status": "conflict", "current": recordOut(*res.Current)})
		default:
			out = append(out, map[string]any{"id": res.ID, "status": "conflict", "current": nil})
		}
	}
	if accepted {
		s.hub.Publish(s.spaceMemberIDs(r, sp.ID), events.Event{Type: "space", App: sp.App, Data: map[string]any{"space_id": sp.ID, "seq": seq}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"seq": seq, "results": out})
}

func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	recs, more, err := s.st.Changes(r.Context(), sp.ID, since, limit)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]recordJSON, 0, len(recs))
	next := since
	for _, rec := range recs {
		out = append(out, recordOut(rec))
		next = rec.Rev
	}
	if !more && sp.Seq > next {
		next = sp.Seq
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": out, "next": next, "more": more})
}

// --- Blobs (Chiffrate im Dateisystem, Vermerk in der Datenbank) ---

func (s *Server) blobPath(spaceID, blobID string) string {
	return filepath.Join(s.blobDir, spaceID, blobID)
}

func (s *Server) removeBlobDir(spaceID string) {
	if reSpace.MatchString(spaceID) {
		_ = os.RemoveAll(filepath.Join(s.blobDir, spaceID))
	}
}

func (s *Server) handlePutBlob(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	bid := r.PathValue("bid")
	if !reBlob.MatchString(bid) {
		writeErr(w, http.StatusBadRequest, "bad_request", "blob_id: 16 Byte base64url")
		return
	}
	if exists, err := s.st.BlobExists(r.Context(), sp.ID, bid); err != nil || exists {
		if err != nil {
			s.internal(w, r, err)
		} else {
			writeErr(w, http.StatusConflict, "conflict", "Blob existiert (Blobs sind unveränderlich)")
		}
		return
	}
	dir := filepath.Join(s.blobDir, sp.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.internal(w, r, err)
		return
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		s.internal(w, r, err)
		return
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, http.MaxBytesReader(w, r.Body, s.cfg.MaxBlobBytes))
	closeErr := tmp.Close()
	if err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "Blob zu groß")
			return
		}
		writeErr(w, http.StatusBadRequest, "bad_request", "Upload abgebrochen")
		return
	}
	if closeErr != nil {
		s.internal(w, r, closeErr)
		return
	}
	if n < 28 {
		writeErr(w, http.StatusBadRequest, "bad_request", "Blob leer")
		return
	}
	if err := os.Rename(tmp.Name(), s.blobPath(sp.ID, bid)); err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.st.PutBlob(r.Context(), sp.ID, bid, n); err != nil {
		_ = os.Remove(s.blobPath(sp.ID, bid))
		s.storeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"blob_id": bid, "size": n})
}

func (s *Server) handleGetBlob(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	bid := r.PathValue("bid")
	exists, err := s.st.BlobExists(r.Context(), sp.ID, bid)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !exists || !reBlob.MatchString(bid) {
		writeErr(w, http.StatusNotFound, "not_found", "nicht gefunden")
		return
	}
	f, err := os.Open(s.blobPath(sp.ID, bid))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "nicht gefunden")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "", time.Time{}, f)
}

func (s *Server) handleDeleteBlob(w http.ResponseWriter, r *http.Request, se *store.Session) {
	sp, ok := s.loadSpace(w, r, se)
	if !ok {
		return
	}
	bid := r.PathValue("bid")
	if err := s.st.DeleteBlob(r.Context(), sp.ID, bid); err != nil {
		s.storeErr(w, r, err)
		return
	}
	if reBlob.MatchString(bid) {
		_ = os.Remove(s.blobPath(sp.ID, bid))
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Live-Meldungen (SSE) ---

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, se *store.Session) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "internal", "kein Streaming")
		return
	}
	// Lange Verbindung: Schreib-Zeitlimit des Servers aufheben.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, ": ok\n\n")
	fl.Flush()
	sub := s.hub.Subscribe(se.User.ID, se.Device.App)
	defer s.hub.Unsubscribe(sub)
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
		case ev := <-sub.C:
			data, _ := json.Marshal(ev.Data)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
		}
		fl.Flush()
	}
}
