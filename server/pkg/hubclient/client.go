// Paket hubclient ist ein schlanker Referenz-Client für Protokoll v1.
//
// Er zeigt, wie Apps das Protokoll umsetzen, und wird von den
// Ende-zu-Ende-Tests benutzt. Apps (Flutter) nutzen das Dart-Paket bzw.
// setzen docs/CLIENT-GUIDE.md um.
package hubclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	hc "github.com/mai-space/app-hub/server/pkg/hubcrypto"
)

// Identity ist das Identitäts-Schlüsselpaar eines Kontos.
type Identity struct {
	SignSK ed25519.PrivateKey
	EncSK  []byte
	EncPK  []byte
}

// NewIdentity erzeugt eine neue Identität.
func NewIdentity() Identity {
	_, sk, err := ed25519.GenerateKey(hc.Rand)
	if err != nil {
		panic(err)
	}
	esk, epk := hc.NewX25519()
	return Identity{SignSK: sk, EncSK: esk, EncPK: epk}
}

// SignPK liefert den öffentlichen Signaturschlüssel.
func (i Identity) SignPK() []byte { return i.SignSK.Public().(ed25519.PublicKey) }

// Fingerprint liefert den Sicherheitscode.
func (i Identity) Fingerprint() string {
	return hc.FormatFingerprint(hc.Fingerprint(i.SignPK(), i.EncPK))
}

// Secret ist das Identitäts-Geheimnis (Protokoll § 4.6).
type Secret struct {
	V      int    `json:"v"`
	UserID string `json:"user_id"`
	Handle string `json:"handle"`
	Server string `json:"server"`
	SignSK string `json:"sign_sk"`
	EncSK  string `json:"enc_sk"`
}

// ToSecret exportiert die Identität.
func (i Identity) ToSecret(userID, handle, server string) Secret {
	return Secret{V: 1, UserID: userID, Handle: handle, Server: server, SignSK: hc.B64(i.SignSK.Seed()), EncSK: hc.B64(i.EncSK)}
}

// FromSecret stellt die Identität wieder her.
func FromSecret(s Secret) (Identity, error) {
	seed, err := hc.UnB64(s.SignSK)
	if err != nil || len(seed) != 32 {
		return Identity{}, fmt.Errorf("sign_sk ungültig")
	}
	esk, err := hc.UnB64(s.EncSK)
	if err != nil {
		return Identity{}, err
	}
	epk, err := hc.X25519Public(esk)
	if err != nil {
		return Identity{}, err
	}
	return Identity{SignSK: ed25519.NewKeyFromSeed(seed), EncSK: esk, EncPK: epk}, nil
}

// Error ist eine Fehlerantwort des Servers.
type Error struct {
	Status  int
	Code    string
	Message string
	Extra   map[string]any
}

func (e *Error) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

// Client spricht mit einem Server als ein Gerät.
type Client struct {
	BaseURL  string
	HTTP     *http.Client
	App      string
	Identity Identity
	Device   ed25519.PrivateKey
	UserID   string
	DeviceID string
	Token    string
}

// New erzeugt einen Client mit neuem Geräteschlüssel.
func New(baseURL, app string, id Identity) *Client {
	_, dk, err := ed25519.GenerateKey(hc.Rand)
	if err != nil {
		panic(err)
	}
	return &Client{BaseURL: baseURL, HTTP: http.DefaultClient, App: app, Identity: id, Device: dk}
}

// Do schickt eine JSON-Anfrage; out darf nil sein.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error map[string]any `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		er := &Error{Status: resp.StatusCode, Extra: e.Error}
		er.Code, _ = e.Error["code"].(string)
		er.Message, _ = e.Error["message"].(string)
		return er
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (c *Client) deviceJSON(name string) map[string]any {
	now := time.Now().Unix()
	pk := c.Device.Public().(ed25519.PublicKey)
	cert := ed25519.Sign(c.Identity.SignSK, hc.DeviceCertMsg(pk, now, c.App))
	return map[string]any{"pk": hc.B64(pk), "name": name, "platform": "test", "app": c.App, "issued_at": now, "cert": hc.B64(cert)}
}

// Register legt ein Konto an (setupCode oder inviteCode, sonst offen).
func (c *Client) Register(ctx context.Context, handle, setupCode, inviteCode string) error {
	var out struct {
		UserID   string `json:"user_id"`
		DeviceID string `json:"device_id"`
		Token    string `json:"token"`
	}
	err := c.Do(ctx, "POST", "/v1/accounts", map[string]any{
		"handle":      handle,
		"identity":    map[string]any{"sign_pk": hc.B64(c.Identity.SignPK()), "enc_pk": hc.B64(c.Identity.EncPK)},
		"device":      c.deviceJSON("Testgerät"),
		"setup_code":  setupCode,
		"invite_code": inviteCode,
	}, &out)
	if err != nil {
		return err
	}
	c.UserID, c.DeviceID, c.Token = out.UserID, out.DeviceID, out.Token
	return nil
}

// Enroll nimmt dieses Gerät in ein bestehendes Konto auf.
func (c *Client) Enroll(ctx context.Context, userID string) error {
	var out struct {
		DeviceID string `json:"device_id"`
		Token    string `json:"token"`
	}
	if err := c.Do(ctx, "POST", "/v1/devices/enroll", map[string]any{"user_id": userID, "device": c.deviceJSON("Zweitgerät")}, &out); err != nil {
		return err
	}
	c.UserID, c.DeviceID, c.Token = userID, out.DeviceID, out.Token
	return nil
}

// Login meldet das Gerät per Challenge/Response an.
func (c *Client) Login(ctx context.Context) error {
	pk := hc.B64(c.Device.Public().(ed25519.PublicKey))
	var ch struct {
		Challenge string `json:"challenge"`
	}
	c.Token = ""
	if err := c.Do(ctx, "POST", "/v1/auth/challenge", map[string]any{"device_pk": pk}, &ch); err != nil {
		return err
	}
	raw, err := hc.UnB64(ch.Challenge)
	if err != nil {
		return err
	}
	var out struct {
		Token    string `json:"token"`
		UserID   string `json:"user_id"`
		DeviceID string `json:"device_id"`
	}
	sig := ed25519.Sign(c.Device, hc.AuthMsg(raw))
	if err := c.Do(ctx, "POST", "/v1/auth/token", map[string]any{"device_pk": pk, "challenge": ch.Challenge, "signature": hc.B64(sig)}, &out); err != nil {
		return err
	}
	c.Token, c.UserID, c.DeviceID = out.Token, out.UserID, out.DeviceID
	return nil
}

// Member eines Space oder einer Familie (öffentliche Daten).
type Member struct {
	UserID   string `json:"user_id"`
	Handle   string `json:"handle"`
	Role     string `json:"role"`
	Identity struct {
		SignPK string `json:"sign_pk"`
		EncPK  string `json:"enc_pk"`
	} `json:"identity"`
}

// Family wie vom Server geliefert.
type Family struct {
	FamilyID string   `json:"family_id"`
	Role     string   `json:"role"`
	Members  []Member `json:"members"`
	Settings struct {
		AIApps []string `json:"ai_apps"`
	} `json:"settings"`
}

// Space wie vom Server geliefert.
type Space struct {
	SpaceID        string   `json:"space_id"`
	App            string   `json:"app"`
	Kind           string   `json:"kind"`
	FamilyID       *string  `json:"family_id"`
	Epoch          int      `json:"epoch"`
	Seq            int64    `json:"seq"`
	MissingWraps   []string `json:"missing_wraps"`
	RotationNeeded bool     `json:"rotation_needed"`
	Members        []Member `json:"members"`
}

// Wrap wie im Protokoll.
type Wrap struct {
	UserID    string `json:"user_id"`
	Epoch     int    `json:"epoch"`
	Wrapped   string `json:"wrapped"`
	SignerID  string `json:"signer_id"`
	Signature string `json:"signature"`
}

// MakeWrap verpackt einen Space-Schlüssel für einen Empfänger.
func (c *Client) MakeWrap(spaceID string, epoch int, key []byte, recipientID string, recipientEncPK []byte) (Wrap, error) {
	ctx := hc.SpaceKeyContext(spaceID, epoch, recipientID)
	wrapped, err := hc.SealPK(recipientEncPK, key, ctx)
	if err != nil {
		return Wrap{}, err
	}
	sig := ed25519.Sign(c.Identity.SignSK, hc.WrapSigMsg(ctx, wrapped))
	return Wrap{UserID: recipientID, Epoch: epoch, Wrapped: hc.B64(wrapped), SignerID: c.UserID, Signature: hc.B64(sig)}, nil
}

// OpenWrap entpackt einen Wrap und prüft die Signatur gegen signerSignPK.
func (c *Client) OpenWrap(spaceID string, w Wrap, signerSignPK []byte) ([]byte, error) {
	ctx := hc.SpaceKeyContext(spaceID, w.Epoch, w.UserID)
	wrapped, err := hc.UnB64(w.Wrapped)
	if err != nil {
		return nil, err
	}
	sig, err := hc.UnB64(w.Signature)
	if err != nil {
		return nil, err
	}
	if !hc.Verify(signerSignPK, hc.WrapSigMsg(ctx, wrapped), sig) {
		return nil, fmt.Errorf("Wrap-Signatur ungültig")
	}
	return hc.OpenPK(c.Identity.EncSK, wrapped, ctx)
}

// NewSpaceID erzeugt eine Space-ID.
func NewSpaceID() string { return "spc_" + hex.EncodeToString(hc.RandomBytes(16)) }

// Plain ist der Klartext eines Datensatzes (Protokoll § 10.2).
type Plain struct {
	V    int             `json:"v"`
	C    string          `json:"c"`
	K    string          `json:"k"`
	HLC  int64           `json:"hlc"`
	Node string          `json:"node"`
	By   string          `json:"by"`
	Del  bool            `json:"del"`
	D    json.RawMessage `json:"d"`
}

// Record wie vom Server.
type Record struct {
	ID         string `json:"id"`
	Rev        int64  `json:"rev"`
	Epoch      int    `json:"epoch"`
	Deleted    bool   `json:"deleted"`
	Ciphertext string `json:"ciphertext"`
}

// SealRecord verschlüsselt einen Datensatz.
func SealRecord(spaceID string, key1, keyEpoch []byte, epoch int, p Plain) (id, ct string, err error) {
	id = hc.RecordID(hc.RecordIDKey(key1, spaceID), p.C, p.K)
	pt, err := json.Marshal(p)
	if err != nil {
		return "", "", err
	}
	sealed, err := hc.SealSym(keyEpoch, pt, hc.RecordAAD(spaceID, id, epoch))
	return id, hc.B64(sealed), err
}

// OpenRecord entschlüsselt einen Datensatz.
func OpenRecord(spaceID string, key []byte, r Record) (Plain, error) {
	var p Plain
	raw, err := hc.UnB64(r.Ciphertext)
	if err != nil {
		return p, err
	}
	pt, err := hc.OpenSym(key, raw, hc.RecordAAD(spaceID, r.ID, r.Epoch))
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(pt, &p)
}

// Change ist eine Schreibanfrage.
type Change struct {
	ID         string `json:"id"`
	BaseRev    int64  `json:"base_rev"`
	Epoch      int    `json:"epoch"`
	Deleted    bool   `json:"deleted"`
	Ciphertext string `json:"ciphertext"`
}

// PushResult je Änderung.
type PushResult struct {
	ID      string  `json:"id"`
	Status  string  `json:"status"`
	Rev     int64   `json:"rev"`
	Current *Record `json:"current"`
}

// Push lädt Änderungen hoch.
func (c *Client) Push(ctx context.Context, spaceID string, changes []Change) ([]PushResult, error) {
	var out struct {
		Results []PushResult `json:"results"`
	}
	err := c.Do(ctx, "POST", "/v1/spaces/"+spaceID+"/push", map[string]any{"changes": changes}, &out)
	return out.Results, err
}

// Changes holt Änderungen ab since.
func (c *Client) Changes(ctx context.Context, spaceID string, since int64) ([]Record, int64, error) {
	var out struct {
		Changes []Record `json:"changes"`
		Next    int64    `json:"next"`
	}
	err := c.Do(ctx, "GET", "/v1/spaces/"+spaceID+"/changes?since="+strconv.FormatInt(since, 10), nil, &out)
	return out.Changes, out.Next, err
}

// Link bereitet eine Kopplung vor und liefert den Kopplungs-Link.
func (c *Client) Link(ctx context.Context, handle string) (string, error) {
	secret := hc.RandomBytes(32)
	sj, _ := json.Marshal(c.Identity.ToSecret(c.UserID, handle, c.BaseURL))
	bundle, err := hc.SealSym(hc.HKDF(secret, nil, hc.InfoLink, 32), sj, []byte(hc.AADLink))
	if err != nil {
		return "", err
	}
	var out struct {
		LinkID string `json:"link_id"`
	}
	if err := c.Do(ctx, "POST", "/v1/links", map[string]any{"bundle": hc.B64(bundle)}, &out); err != nil {
		return "", err
	}
	q := url.Values{"s": {c.BaseURL}, "l": {out.LinkID}, "k": {hc.B64(secret)}}
	return "maihub:1/link?" + q.Encode(), nil
}

// FetchLink löst einen Kopplungs-Link ein und liefert das Geheimnis.
func FetchLink(ctx context.Context, link string) (Secret, error) {
	var s Secret
	u, err := url.Parse(link)
	if err != nil {
		return s, err
	}
	q := u.Query()
	secret, err := hc.UnB64(q.Get("k"))
	if err != nil {
		return s, err
	}
	c := &Client{BaseURL: q.Get("s"), HTTP: http.DefaultClient}
	var out struct {
		Bundle string `json:"bundle"`
	}
	if err := c.Do(ctx, "GET", "/v1/links/"+q.Get("l"), nil, &out); err != nil {
		return s, err
	}
	raw, err := hc.UnB64(out.Bundle)
	if err != nil {
		return s, err
	}
	pt, err := hc.OpenSym(hc.HKDF(secret, nil, hc.InfoLink, 32), raw, []byte(hc.AADLink))
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(pt, &s)
}
