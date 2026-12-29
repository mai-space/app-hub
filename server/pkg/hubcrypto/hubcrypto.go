// Paket hubcrypto implementiert die Kryptosuite "mai-hub-1" (docs/PROTOCOL.md § 4).
//
// Der Server braucht davon nur die Signaturprüfung; der Rest dient dem
// Referenz-Client, den Tests und den Prüfwerten (docs/test-vectors.json).
package hubcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"
)

// Suite ist die Kennung der Kryptosuite.
const Suite = "mai-hub-1"

// Kontext-Zeichenketten (Protokoll § 4).
const (
	ctxSeal        = "mai-hub-1/seal|"
	ctxFingerprint = "mai-hub-1/fingerprint"
	ctxDeviceCert  = "mai-hub-1/device-cert"
	ctxAuth        = "mai-hub-1/auth"
	ctxRecovery    = "mai-hub-1/recovery"
	ctxWrap        = "mai-hub-1/wrap"
	ctxSpaceKey    = "mai-hub-1/space-key|"
	ctxRecordID    = "mai-hub-1/record-id|"
	ctxRecord      = "mai-hub-1/record|"
	ctxBlob        = "mai-hub-1/blob|"
	ctxMeta        = "mai-hub-1/meta|"
	InfoLink       = "mai-hub-1/link"
	InfoRecAuth    = "mai-hub-1/recovery-auth"
	InfoRecEnc     = "mai-hub-1/recovery-enc"
	AADLink        = "mai-hub-1/link"
	AADRecoveryPfx = "mai-hub-1/recovery|"
)

var (
	ErrDecrypt = errors.New("hubcrypto: entschlüsseln fehlgeschlagen")
	ErrShort   = errors.New("hubcrypto: Daten zu kurz")
)

// Rand ist die Zufallsquelle; Tests für Prüfwerte ersetzen sie.
var Rand io.Reader = rand.Reader

// B64 kodiert base64url ohne Auffüllung.
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// UnB64 dekodiert base64url ohne Auffüllung (toleriert Auffüllung).
func UnB64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// RandomBytes liefert n Zufallsbytes.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(Rand, b); err != nil {
		panic(err)
	}
	return b
}

// HKDF leitet L Bytes ab.
func HKDF(ikm, salt []byte, info string, l int) []byte {
	out, err := hkdf.Key(sha256.New, ikm, salt, info, l)
	if err != nil {
		panic(err)
	}
	return out
}

// SealSym: nonce(12) ‖ AES-256-GCM(key, nonce, pt, aad) (§ 4.1).
func SealSym(key, plaintext, aad []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	nonce := RandomBytes(12)
	return g.Seal(nonce, nonce, plaintext, aad), nil
}

// SealSymNonce wie SealSym, aber mit vorgegebener Nonce – nur für Prüfwerte.
func SealSymNonce(key, nonce, plaintext, aad []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != 12 {
		return nil, errors.New("hubcrypto: Nonce muss 12 Byte haben")
	}
	return g.Seal(append([]byte{}, nonce...), nonce, plaintext, aad), nil
}

// OpenSym kehrt SealSym um.
func OpenSym(key, sealed, aad []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < 12+16 {
		return nil, ErrShort
	}
	pt, err := g.Open(nil, sealed[:12], sealed[12:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("hubcrypto: Schlüssel muss 32 Byte haben")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// NewX25519 erzeugt ein X25519-Paar (privat, öffentlich).
func NewX25519() (priv, pub []byte) {
	k, err := ecdh.X25519().GenerateKey(Rand)
	if err != nil {
		panic(err)
	}
	return k.Bytes(), k.PublicKey().Bytes()
}

// X25519Public berechnet den öffentlichen Schlüssel.
func X25519Public(priv []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

func x25519(priv, pub []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	// ecdh lehnt ein Ergebnis aus lauter Nullen selbst ab (§ 4.2).
	return k.ECDH(p)
}

// SealPK verpackt plaintext für recipientPub (§ 4.2).
func SealPK(recipientPub, plaintext []byte, context string) ([]byte, error) {
	esk, _ := NewX25519()
	return SealPKWith(esk, RandomBytes(12), recipientPub, plaintext, context)
}

// SealPKWith wie SealPK mit vorgegebenem Einmalschlüssel und Nonce – für Prüfwerte.
func SealPKWith(esk, nonce, recipientPub, plaintext []byte, context string) ([]byte, error) {
	epk, err := X25519Public(esk)
	if err != nil {
		return nil, err
	}
	shared, err := x25519(esk, recipientPub)
	if err != nil {
		return nil, err
	}
	key := HKDF(shared, concat(epk, recipientPub), ctxSeal+context, 32)
	ct, err := SealSymNonce(key, nonce, plaintext, []byte(context))
	if err != nil {
		return nil, err
	}
	return concat(epk, ct), nil
}

// OpenPK kehrt SealPK um.
func OpenPK(recipientPriv, sealed []byte, context string) ([]byte, error) {
	if len(sealed) < 32+12+16 {
		return nil, ErrShort
	}
	pub, err := X25519Public(recipientPriv)
	if err != nil {
		return nil, err
	}
	epk := sealed[:32]
	shared, err := x25519(recipientPriv, epk)
	if err != nil {
		return nil, ErrDecrypt
	}
	key := HKDF(shared, concat(epk, pub), ctxSeal+context, 32)
	return OpenSym(key, sealed[32:], []byte(context))
}

// Fingerprint liefert die 20 Byte des Sicherheitscodes (§ 4.3).
func Fingerprint(signPK, encPK []byte) []byte {
	h := sha256.Sum256(concat([]byte(ctxFingerprint), signPK, encPK))
	return h[:20]
}

// FormatFingerprint: Base32 in 8 Vierergruppen.
func FormatFingerprint(fp []byte) string {
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(fp)
	var parts []string
	for i := 0; i < len(s); i += 4 {
		parts = append(parts, s[i:min(i+4, len(s))])
	}
	return strings.Join(parts, " ")
}

// DeviceCertMsg baut die zu signierende Nachricht des Geräte-Zertifikats (§ 4.4).
func DeviceCertMsg(devicePK []byte, issuedAt int64, app string) []byte {
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(issuedAt))
	return concat([]byte(ctxDeviceCert), []byte{0}, devicePK, ts[:], []byte(app))
}

// AuthMsg: zu signierende Anmelde-Nachricht (§ 5).
func AuthMsg(challenge []byte) []byte { return concat([]byte(ctxAuth), []byte{0}, challenge) }

// RecoveryMsg: zu signierende Wiederherstellungs-Nachricht (§ 6.6).
func RecoveryMsg(challenge []byte) []byte {
	return concat([]byte(ctxRecovery), []byte{0}, challenge)
}

// SpaceKeyContext: Kontext eines Wraps (§ 7.3).
func SpaceKeyContext(spaceID string, epoch int, recipient string) string {
	return ctxSpaceKey + spaceID + "|" + strconv.Itoa(epoch) + "|" + recipient
}

// WrapSigMsg: zu signierende Nachricht eines Wraps.
func WrapSigMsg(context string, wrapped []byte) []byte {
	return concat([]byte(ctxWrap), []byte{0}, []byte(context), []byte{0}, wrapped)
}

// RecordIDKey leitet den Schlüssel für Datensatz-IDs ab (§ 10.2).
func RecordIDKey(spaceKeyEpoch1 []byte, spaceID string) []byte {
	return HKDF(spaceKeyEpoch1, nil, ctxRecordID+spaceID, 32)
}

// RecordID berechnet die undurchsichtige Datensatz-ID.
func RecordID(idKey []byte, collection, key string) string {
	m := hmac.New(sha256.New, idKey)
	m.Write([]byte(collection + "/" + key))
	return B64(m.Sum(nil)[:16])
}

// RecordAAD bindet ein Chiffrat an Space, ID und Epoche.
func RecordAAD(spaceID, recordID string, epoch int) []byte {
	return []byte(ctxRecord + spaceID + "|" + recordID + "|" + strconv.Itoa(epoch))
}

// BlobAAD bindet ein Blob-Chiffrat an Space und Blob-ID.
func BlobAAD(spaceID, blobID string) []byte { return []byte(ctxBlob + spaceID + "|" + blobID) }

// MetaAAD für die verschlüsselten Space-Metadaten.
func MetaAAD(spaceID string) []byte { return []byte(ctxMeta + spaceID) }

// RecoveryKeys leitet aus dem Wiederherstellungsschlüssel das Anmelde-Paar
// (Ed25519) und den Verschlüsselungsschlüssel ab (§ 4.5).
func RecoveryKeys(rk []byte) (ed25519.PrivateKey, []byte) {
	seed := HKDF(rk, nil, InfoRecAuth, 32)
	return ed25519.NewKeyFromSeed(seed), HKDF(rk, nil, InfoRecEnc, 32)
}

// FormatRecoveryKey zeigt den Wiederherstellungsschlüssel in Vierergruppen.
func FormatRecoveryKey(rk []byte) string { return FormatFingerprint(rk) }

// ParseRecoveryKey liest die Anzeigeform (Leerzeichen/Bindestriche egal).
func ParseRecoveryKey(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(s))
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("hubcrypto: ungültiger Wiederherstellungsschlüssel")
	}
	return b, nil
}

// Verify prüft eine Ed25519-Signatur mit Längenprüfung.
func Verify(pub, msg, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize &&
		ed25519.Verify(pub, msg, sig)
}

// HLC ist die hybride Uhr (§ 10.3): (unix_millis << 16) | counter.
type HLC struct{ last int64 }

// Next liefert den nächsten Zeitstempel für eine lokale Änderung.
func (c *HLC) Next(nowMillis int64) int64 {
	c.last = max(c.last+1, nowMillis<<16)
	return c.last
}

// Observe merkt sich einen fremden Zeitstempel.
func (c *HLC) Observe(remote int64) { c.last = max(c.last, remote) }

func concat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
