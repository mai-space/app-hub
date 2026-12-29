package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mai-space/app-hub/server/internal/ai"
	"github.com/mai-space/app-hub/server/internal/config"
	"github.com/mai-space/app-hub/server/internal/store"
	"github.com/mai-space/app-hub/server/pkg/hubclient"
	hc "github.com/mai-space/app-hub/server/pkg/hubcrypto"
)

const setup = "TEST SETU PCOD E123"

type fakeAI struct{ last ai.Request }

func (f *fakeAI) Chat(_ context.Context, r ai.Request) (ai.Response, error) {
	f.last = r
	return ai.Response{Model: r.Model, Content: `{"ok":true}`, PromptTokens: 3, CompletionTokens: 2}, nil
}

func newTestServer(t *testing.T, aiOn bool) (*httptest.Server, *fakeAI) {
	t.Helper()
	env := map[string]string{"HUB_DATA_DIR": t.TempDir()}
	if aiOn {
		env["HUB_AI_ENABLED"] = "true"
		env["HUB_AI_APPS"] = "mealprep,doctor"
	}
	cfg, err := config.FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	fa := &fakeAI{}
	var backend ai.Backend
	if aiOn {
		backend = fa
	}
	srv, err := New(Options{Config: cfg, Store: st, AI: backend, SetupCode: setup, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, fa
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err error, status int) *hubclient.Error {
	t.Helper()
	var e *hubclient.Error
	if !errors.As(err, &e) || e.Status != status {
		t.Fatalf("erwartet HTTP %d, bekommen %v", status, err)
	}
	return e
}

func pk(m hubclient.Member) (sign, enc []byte) {
	s, _ := hc.UnB64(m.Identity.SignPK)
	e, _ := hc.UnB64(m.Identity.EncPK)
	return s, e
}

// Familie mit zwei Konten, gemeinsamer Budget-Space, Sync, Konflikt,
// Entfernen und Rotation – der Kernablauf des Protokolls.
func TestFamilySyncFlow(t *testing.T) {
	ts, _ := newTestServer(t, false)
	ctx := context.Background()

	alex := hubclient.New(ts.URL, "budget", hubclient.NewIdentity())
	// Ohne Einrichtungscode geht nichts.
	wantErr(t, alex.Register(ctx, "alex", "", ""), 403)
	must(t, alex.Register(ctx, "alex", strings.ToLower(setup), ""))

	var fam hubclient.Family
	must(t, alex.Do(ctx, "POST", "/v1/families", map[string]any{}, &fam))
	if fam.Role != "admin" {
		t.Fatalf("Ersteller sollte admin sein: %+v", fam)
	}
	var inv struct {
		Code string `json:"code"`
	}
	must(t, alex.Do(ctx, "POST", "/v1/families/"+fam.FamilyID+"/invites", map[string]any{"max_uses": 1}, &inv))

	sam := hubclient.New(ts.URL, "budget", hubclient.NewIdentity())
	wantErr(t, sam.Register(ctx, "sam", "", ""), 403) // ohne Einladung
	must(t, sam.Register(ctx, "sam", "", inv.Code))
	// Einladung ist verbraucht.
	wantErr(t, hubclient.New(ts.URL, "budget", hubclient.NewIdentity()).Register(ctx, "kim", "", inv.Code), 410)

	// Alex legt den Familien-Space an – zunächst nur mit eigenem Wrap.
	sid := hubclient.NewSpaceID()
	key1 := hc.RandomBytes(32)
	w, err := alex.MakeWrap(sid, 1, key1, alex.UserID, alex.Identity.EncPK)
	must(t, err)
	var sp hubclient.Space
	must(t, alex.Do(ctx, "POST", "/v1/spaces", map[string]any{"space_id": sid, "app": "budget", "kind": "family", "family_id": fam.FamilyID, "wraps": []any{w}}, &sp))
	if len(sp.MissingWraps) != 1 || sp.MissingWraps[0] != sam.UserID {
		t.Fatalf("Sam sollte einen Wrap brauchen: %+v", sp.MissingWraps)
	}
	// Ein zweiter Familien-Space derselben App ist nicht erlaubt.
	sid2 := hubclient.NewSpaceID()
	w2, _ := alex.MakeWrap(sid2, 1, key1, alex.UserID, alex.Identity.EncPK)
	e := wantErr(t, alex.Do(ctx, "POST", "/v1/spaces", map[string]any{"space_id": sid2, "app": "budget", "kind": "family", "family_id": fam.FamilyID, "wraps": []any{w2}}, nil), 409)
	if e.Extra["existing_space_id"] != sid {
		t.Fatalf("existing_space_id fehlt: %+v", e.Extra)
	}

	// Alex verpackt für Sam.
	var famNow hubclient.Family
	must(t, alex.Do(ctx, "GET", "/v1/families/"+fam.FamilyID, nil, &famNow))
	var samMember hubclient.Member
	for _, m := range famNow.Members {
		if m.UserID == sam.UserID {
			samMember = m
		}
	}
	_, samEnc := pk(samMember)
	ws, err := alex.MakeWrap(sid, 1, key1, sam.UserID, samEnc)
	must(t, err)
	must(t, alex.Do(ctx, "POST", "/v1/spaces/"+sid+"/keys", map[string]any{"wraps": []any{ws}}, &sp))
	if len(sp.MissingWraps) != 0 {
		t.Fatalf("keine Wraps mehr fehlend erwartet: %+v", sp.MissingWraps)
	}

	// Sam holt den Schlüssel und prüft die Signatur von Alex.
	var keys struct {
		Wraps []hubclient.Wrap `json:"wraps"`
	}
	must(t, sam.Do(ctx, "GET", "/v1/spaces/"+sid+"/keys", nil, &keys))
	samKey, err := sam.OpenWrap(sid, keys.Wraps[0], alex.Identity.SignPK())
	must(t, err)
	if !bytes.Equal(samKey, key1) {
		t.Fatal("Space-Schlüssel stimmt nicht")
	}
	// Mit falschem Absender schlägt die Prüfung fehl.
	if _, err := sam.OpenWrap(sid, keys.Wraps[0], sam.Identity.SignPK()); err == nil {
		t.Fatal("Signaturprüfung hätte fehlschlagen müssen")
	}

	// Alex schreibt eine Buchung.
	p := hubclient.Plain{V: 1, C: "transaction", K: "t1", HLC: 100 << 16, Node: alex.DeviceID, By: alex.UserID, D: json.RawMessage(`{"amount_cents":-1299,"note":"Bäcker"}`)}
	id, ct, err := hubclient.SealRecord(sid, key1, key1, 1, p)
	must(t, err)
	res, err := alex.Push(ctx, sid, []hubclient.Change{{ID: id, BaseRev: 0, Epoch: 1, Ciphertext: ct}})
	must(t, err)
	if res[0].Status != "ok" || res[0].Rev != 1 {
		t.Fatalf("push: %+v", res)
	}

	// Sam liest und entschlüsselt.
	recs, next, err := sam.Changes(ctx, sid, 0)
	must(t, err)
	if len(recs) != 1 || next != 1 {
		t.Fatalf("changes: %+v next=%d", recs, next)
	}
	got, err := hubclient.OpenRecord(sid, samKey, recs[0])
	must(t, err)
	if got.K != "t1" || !strings.Contains(string(got.D), "Bäcker") {
		t.Fatalf("Klartext falsch: %+v", got)
	}
	// Der Server hat keinen Klartext gesehen.
	if strings.Contains(recs[0].Ciphertext, "B\u00e4cker") {
		t.Fatal("Klartext im Chiffrat")
	}

	// Konflikt: Sam schreibt mit veralteter base_rev.
	p2 := p
	p2.HLC, p2.Node, p2.D = 101<<16, sam.DeviceID, json.RawMessage(`{"amount_cents":-1399}`)
	_, ct2, _ := hubclient.SealRecord(sid, key1, key1, 1, p2)
	res, err = sam.Push(ctx, sid, []hubclient.Change{{ID: id, BaseRev: 0, Epoch: 1, Ciphertext: ct2}})
	must(t, err)
	if res[0].Status != "conflict" || res[0].Current == nil || res[0].Current.Rev != 1 {
		t.Fatalf("Konflikt erwartet: %+v", res)
	}
	res, err = sam.Push(ctx, sid, []hubclient.Change{{ID: id, BaseRev: 1, Epoch: 1, Ciphertext: ct2}})
	must(t, err)
	if res[0].Status != "ok" || res[0].Rev != 2 {
		t.Fatalf("zweiter Versuch: %+v", res)
	}
	// Manipuliertes Chiffrat unter anderer ID wird beim Öffnen erkannt (AAD).
	forged := recs[0]
	forged.ID = "AAAAAAAAAAAAAAAAAAAAAA"
	if _, err := hubclient.OpenRecord(sid, samKey, forged); err == nil {
		t.Fatal("verschobenes Chiffrat hätte auffallen müssen")
	}

	// App-Bindung: das Fitness-Gerät von Alex sieht den Budget-Space nicht.
	link, err := alex.Link(ctx, "alex")
	must(t, err)
	secret, err := hubclient.FetchLink(ctx, link)
	must(t, err)
	if _, err := hubclient.FetchLink(ctx, link); err == nil {
		t.Fatal("Kopplung darf nur einmal abrufbar sein")
	}
	id2, err := hubclient.FromSecret(secret)
	must(t, err)
	fit := hubclient.New(ts.URL, "fitness", id2)
	must(t, fit.Enroll(ctx, secret.UserID))
	wantErr(t, fit.Do(ctx, "GET", "/v1/spaces/"+sid, nil, nil), 403)
	var list struct {
		Spaces []hubclient.Space `json:"spaces"`
	}
	must(t, fit.Do(ctx, "GET", "/v1/spaces", nil, &list))
	if len(list.Spaces) != 0 {
		t.Fatalf("Fitness-Gerät sieht fremde Spaces: %+v", list.Spaces)
	}

	// Alex entfernt Sam → Zugriff sofort weg, Rotation nötig.
	must(t, alex.Do(ctx, "DELETE", "/v1/families/"+fam.FamilyID+"/members/"+sam.UserID, nil, nil))
	wantErr(t, sam.Do(ctx, "GET", "/v1/spaces/"+sid+"/changes", nil, nil), 404)
	must(t, alex.Do(ctx, "GET", "/v1/spaces/"+sid, nil, &sp))
	if !sp.RotationNeeded {
		t.Fatal("rotation_needed erwartet")
	}
	key2 := hc.RandomBytes(32)
	wr, _ := alex.MakeWrap(sid, 2, key2, alex.UserID, alex.Identity.EncPK)
	must(t, alex.Do(ctx, "POST", "/v1/spaces/"+sid+"/rotate", map[string]any{"epoch": 2, "wraps": []any{wr}}, &sp))
	if sp.Epoch != 2 || sp.RotationNeeded {
		t.Fatalf("Rotation: %+v", sp)
	}
	// Schreiben mit alter Epoche wird abgelehnt.
	_, ct3, _ := hubclient.SealRecord(sid, key1, key1, 1, p)
	e = wantErr(t, func() error {
		_, err := alex.Push(ctx, sid, []hubclient.Change{{ID: id, BaseRev: 2, Epoch: 1, Ciphertext: ct3}})
		return err
	}(), 409)
	if !strings.HasPrefix(e.Message, "stale_epoch") {
		t.Fatalf("stale_epoch erwartet: %+v", e)
	}
	_, ct4, _ := hubclient.SealRecord(sid, key1, key2, 2, p)
	res, err = alex.Push(ctx, sid, []hubclient.Change{{ID: id, BaseRev: 2, Epoch: 2, Ciphertext: ct4}})
	must(t, err)
	if res[0].Status != "ok" {
		t.Fatalf("Push nach Rotation: %+v", res)
	}
}

func TestLoginRecoveryAndRevoke(t *testing.T) {
	ts, _ := newTestServer(t, false)
	ctx := context.Background()
	alex := hubclient.New(ts.URL, "doctor", hubclient.NewIdentity())
	must(t, alex.Register(ctx, "alex", setup, ""))
	must(t, alex.Login(ctx))

	// Wiederherstellungsschlüssel hinterlegen.
	rk := hc.RandomBytes(32)
	authSK, encKey := hc.RecoveryKeys(rk)
	sj, _ := json.Marshal(alex.Identity.ToSecret(alex.UserID, "alex", ts.URL))
	bundle, _ := hc.SealSym(encKey, sj, []byte(hc.AADRecoveryPfx+alex.UserID))
	must(t, alex.Do(ctx, "PUT", "/v1/account/recovery", map[string]any{"auth_pk": hc.B64(authSK.Public().(ed25519.PublicKey)), "bundle": hc.B64(bundle)}, nil))

	// Alle Geräte verloren: mit Schlüssel aus der Anzeigeform wiederherstellen.
	rk2, err := hc.ParseRecoveryKey(strings.ToLower(hc.FormatRecoveryKey(rk)))
	must(t, err)
	authSK2, encKey2 := hc.RecoveryKeys(rk2)
	anon := &hubclient.Client{BaseURL: ts.URL, HTTP: http.DefaultClient}
	var ch struct {
		Challenge string `json:"challenge"`
	}
	must(t, anon.Do(ctx, "POST", "/v1/recovery/challenge", map[string]any{"handle": "alex"}, &ch))
	raw, _ := hc.UnB64(ch.Challenge)
	var rec struct {
		UserID string `json:"user_id"`
		Bundle string `json:"bundle"`
	}
	must(t, anon.Do(ctx, "POST", "/v1/recovery/fetch", map[string]any{"handle": "alex", "challenge": ch.Challenge, "signature": hc.B64(ed25519.Sign(authSK2, hc.RecoveryMsg(raw)))}, &rec))
	braw, _ := hc.UnB64(rec.Bundle)
	pt, err := hc.OpenSym(encKey2, braw, []byte(hc.AADRecoveryPfx+rec.UserID))
	must(t, err)
	var secret hubclient.Secret
	must(t, json.Unmarshal(pt, &secret))
	id, err := hubclient.FromSecret(secret)
	must(t, err)
	phone2 := hubclient.New(ts.URL, "doctor", id)
	must(t, phone2.Enroll(ctx, rec.UserID))

	// Falsche Signatur bei der Wiederherstellung.
	must(t, anon.Do(ctx, "POST", "/v1/recovery/challenge", map[string]any{"handle": "alex"}, &ch))
	wantErr(t, anon.Do(ctx, "POST", "/v1/recovery/fetch", map[string]any{"handle": "alex", "challenge": ch.Challenge, "signature": hc.B64(make([]byte, 64))}, nil), 401)

	// Fremde Identität kann kein Gerät aufnehmen.
	mallory := hubclient.New(ts.URL, "doctor", hubclient.NewIdentity())
	wantErr(t, mallory.Enroll(ctx, alex.UserID), 400)

	// Widerrufenes Gerät kann sich nicht mehr anmelden und nicht neu aufgenommen werden.
	must(t, phone2.Do(ctx, "DELETE", "/v1/devices/"+alex.DeviceID, nil, nil))
	wantErr(t, alex.Login(ctx), 401)
	alex.Identity = id
	e := wantErr(t, alex.Enroll(ctx, rec.UserID), 403)
	_ = e
}

func TestSpacesBlobsAndEvents(t *testing.T) {
	ts, _ := newTestServer(t, false)
	ctx := context.Background()
	alex := hubclient.New(ts.URL, "doctor", hubclient.NewIdentity())
	must(t, alex.Register(ctx, "alex", setup, ""))

	// Live-Meldungen abonnieren.
	req, _ := http.NewRequest("GET", ts.URL+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+alex.Token)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	defer resp.Body.Close()
	lines := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()

	sid := hubclient.NewSpaceID()
	key := hc.RandomBytes(32)
	w, _ := alex.MakeWrap(sid, 1, key, alex.UserID, alex.Identity.EncPK)
	must(t, alex.Do(ctx, "POST", "/v1/spaces", map[string]any{"space_id": sid, "app": "doctor", "kind": "personal", "wraps": []any{w}}, nil))
	// Falsch signierter Wrap wird abgelehnt.
	bad := w
	bad.Signature = hc.B64(make([]byte, 64))
	wantErr(t, alex.Do(ctx, "POST", "/v1/spaces", map[string]any{"space_id": hubclient.NewSpaceID(), "app": "doctor", "kind": "shared", "wraps": []any{bad}}, nil), 400)

	p := hubclient.Plain{V: 1, C: "finding", K: "f1", HLC: 1 << 16, Node: alex.DeviceID, By: alex.UserID, D: json.RawMessage(`{}`)}
	rid, ct, _ := hubclient.SealRecord(sid, key, key, 1, p)
	_, err = alex.Push(ctx, sid, []hubclient.Change{{ID: rid, Epoch: 1, Ciphertext: ct}})
	must(t, err)

	deadline := time.After(3 * time.Second)
	for found := false; !found; {
		select {
		case l := <-lines:
			found = strings.HasPrefix(l, "data: ") && strings.Contains(l, sid) && strings.Contains(l, `"seq":1`)
		case <-deadline:
			t.Fatal("keine Live-Meldung erhalten")
		}
	}

	// Blob hoch- und herunterladen.
	bid := hc.B64(hc.RandomBytes(16))
	blob, _ := hc.SealSym(hc.RandomBytes(32), []byte("PDF…"), hc.BlobAAD(sid, bid))
	put, _ := http.NewRequest("PUT", ts.URL+"/v1/spaces/"+sid+"/blobs/"+bid, bytes.NewReader(blob))
	put.Header.Set("Authorization", "Bearer "+alex.Token)
	r2, err := http.DefaultClient.Do(put)
	must(t, err)
	r2.Body.Close()
	if r2.StatusCode != 201 {
		t.Fatalf("Blob-Upload: %d", r2.StatusCode)
	}
	get, _ := http.NewRequest("GET", ts.URL+"/v1/spaces/"+sid+"/blobs/"+bid, nil)
	get.Header.Set("Authorization", "Bearer "+alex.Token)
	r3, err := http.DefaultClient.Do(get)
	must(t, err)
	data, _ := io.ReadAll(r3.Body)
	r3.Body.Close()
	if !bytes.Equal(data, blob) {
		t.Fatal("Blob verändert")
	}
	// Unveränderlich.
	put2, _ := http.NewRequest("PUT", ts.URL+"/v1/spaces/"+sid+"/blobs/"+bid, bytes.NewReader(blob))
	put2.Header.Set("Authorization", "Bearer "+alex.Token)
	r4, err := http.DefaultClient.Do(put2)
	must(t, err)
	r4.Body.Close()
	if r4.StatusCode != 409 {
		t.Fatalf("zweiter Upload: %d", r4.StatusCode)
	}
	must(t, alex.Do(ctx, "DELETE", "/v1/spaces/"+sid, nil, nil))
	wantErr(t, alex.Do(ctx, "GET", "/v1/spaces/"+sid, nil, nil), 404)
}

func TestAIGateway(t *testing.T) {
	ts, fa := newTestServer(t, true)
	ctx := context.Background()
	alex := hubclient.New(ts.URL, "mealprep", hubclient.NewIdentity())
	must(t, alex.Register(ctx, "alex", setup, ""))
	var info struct {
		Enabled bool `json:"enabled"`
		Allowed bool `json:"allowed"`
	}
	must(t, alex.Do(ctx, "GET", "/v1/ai", nil, &info))
	if !info.Enabled || info.Allowed {
		t.Fatalf("aktiv, aber noch nicht freigegeben erwartet: %+v", info)
	}
	chat := map[string]any{"app": "mealprep", "messages": []any{map[string]any{"role": "user", "content": "Plan"}}, "format": map[string]any{"type": "object"}}
	wantErr(t, alex.Do(ctx, "POST", "/v1/ai/chat", chat, nil), 403)

	var fam hubclient.Family
	must(t, alex.Do(ctx, "POST", "/v1/families", map[string]any{}, &fam))
	must(t, alex.Do(ctx, "PUT", "/v1/families/"+fam.FamilyID+"/settings", map[string]any{"ai_apps": []string{"mealprep", "budget"}}, nil))
	var out struct {
		Model   string `json:"model"`
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	must(t, alex.Do(ctx, "POST", "/v1/ai/chat", chat, &out))
	if out.Model != "gemma4" || out.Message.Content != `{"ok":true}` || len(fa.last.Format) == 0 {
		t.Fatalf("KI-Antwort: %+v / %+v", out, fa.last)
	}
	// Andere App als die des Geräts: verboten.
	chat["app"] = "doctor"
	wantErr(t, alex.Do(ctx, "POST", "/v1/ai/chat", chat, nil), 403)
	// Budget ist in der Familie freigegeben, aber nicht vom Server (HUB_AI_APPS).
	b := hubclient.New(ts.URL, "budget", alex.Identity)
	must(t, b.Enroll(ctx, alex.UserID))
	chat["app"] = "budget"
	wantErr(t, b.Do(ctx, "POST", "/v1/ai/chat", chat, nil), 403)

	var stats map[string]any
	must(t, alex.Do(ctx, "GET", "/v1/admin/stats", nil, &stats))
	if stats["ai_requests"].(float64) != 1 {
		t.Fatalf("stats: %+v", stats)
	}
}

func TestInfo(t *testing.T) {
	ts, _ := newTestServer(t, false)
	resp, err := http.Get(ts.URL + "/v1/info")
	must(t, err)
	defer resp.Body.Close()
	var info map[string]any
	must(t, json.NewDecoder(resp.Body).Decode(&info))
	if info["protocol"].(float64) != 1 || info["needs_setup"] != true {
		t.Fatalf("info: %+v", info)
	}
}

// Rauchtest gegen einen laufenden Server (CI: frisch gebautes Docker-Image).
// HUB_E2E_URL=http://localhost:8080 HUB_E2E_SETUP=<code> go test -run TestLiveServer ./internal/api/
func TestLiveServer(t *testing.T) {
	base, code := os.Getenv("HUB_E2E_URL"), os.Getenv("HUB_E2E_SETUP")
	if base == "" {
		t.Skip("HUB_E2E_URL nicht gesetzt")
	}
	ctx := context.Background()
	alex := hubclient.New(base, "household", hubclient.NewIdentity())
	must(t, alex.Register(ctx, "alex", code, ""))
	must(t, alex.Login(ctx))
	var fam hubclient.Family
	must(t, alex.Do(ctx, "POST", "/v1/families", map[string]any{}, &fam))
	sid := hubclient.NewSpaceID()
	key := hc.RandomBytes(32)
	w, _ := alex.MakeWrap(sid, 1, key, alex.UserID, alex.Identity.EncPK)
	must(t, alex.Do(ctx, "POST", "/v1/spaces", map[string]any{"space_id": sid, "app": "household", "kind": "family", "family_id": fam.FamilyID, "wraps": []any{w}}, nil))
	p := hubclient.Plain{V: 1, C: "task", K: "laundry", HLC: 1 << 16, Node: alex.DeviceID, By: alex.UserID, D: json.RawMessage(`{"title":"Wäsche"}`)}
	id, ct, _ := hubclient.SealRecord(sid, key, key, 1, p)
	res, err := alex.Push(ctx, sid, []hubclient.Change{{ID: id, Epoch: 1, Ciphertext: ct}})
	must(t, err)
	if res[0].Status != "ok" {
		t.Fatalf("%+v", res)
	}
	recs, _, err := alex.Changes(ctx, sid, 0)
	must(t, err)
	got, err := hubclient.OpenRecord(sid, key, recs[0])
	must(t, err)
	if !strings.Contains(string(got.D), "Wäsche") {
		t.Fatalf("%+v", got)
	}
}
