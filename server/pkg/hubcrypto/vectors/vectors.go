// Paket vectors erzeugt die Prüfwerte docs/test-vectors.json.
//
// Alle Eingaben sind fest, damit andere Implementierungen (Dart, Kotlin)
// Byte für Byte vergleichen können.
package vectors

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"

	hc "github.com/mai-space/app-hub/server/pkg/hubcrypto"
)

func seq(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func h(b []byte) string { return hex.EncodeToString(b) }

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Generate liefert die Prüfwerte als eingerücktes JSON.
func Generate() []byte {
	idSeed := seq(0x01, 32)
	idSign := ed25519.NewKeyFromSeed(idSeed)
	idSignPK := idSign.Public().(ed25519.PublicKey)
	idEncSK := seq(0x21, 32)
	idEncPK := must(hc.X25519Public(idEncSK))
	devSeed := seq(0x41, 32)
	dev := ed25519.NewKeyFromSeed(devSeed)
	devPK := dev.Public().(ed25519.PublicKey)

	symKey := seq(0x61, 32)
	nonce := seq(0x81, 12)
	plain := []byte(`{"hello":"Grüße"}`)
	aad := []byte("mai-hub-1/test")

	esk := seq(0xa1, 32)
	spaceID := "spc_00112233445566778899aabbccddeeff"
	userID := "usr_0123456789abcdef0123456789abcdef"
	spaceKey := seq(0xc1, 32)
	wrapCtx := hc.SpaceKeyContext(spaceID, 1, userID)
	wrapped := must(hc.SealPKWith(esk, nonce, idEncPK, spaceKey, wrapCtx))
	wrapSig := ed25519.Sign(idSign, hc.WrapSigMsg(wrapCtx, wrapped))

	issued := int64(1767225600) // 2026-01-01T00:00:00Z
	certMsg := hc.DeviceCertMsg(devPK, issued, "budget")
	challenge := seq(0x11, 32)

	idKey := hc.RecordIDKey(spaceKey, spaceID)
	recID := hc.RecordID(idKey, "transaction", "7b0e4c2a")
	recPlain := []byte(`{"v":1,"c":"transaction","k":"7b0e4c2a","hlc":115740000000000000,"node":"dev_x","by":"usr_x","del":false,"d":{"amount_cents":-1299}}`)
	recAAD := hc.RecordAAD(spaceID, recID, 1)

	rk := seq(0xe1, 32)
	recAuth, recEnc := hc.RecoveryKeys(rk)
	linkSecret := seq(0x31, 32)

	var clock hc.HLC
	hlc1 := clock.Next(1767225600000)
	hlc2 := clock.Next(1767225600000)
	clock.Observe(hlc2 + 100)
	hlc3 := clock.Next(1767225599000)

	out := map[string]any{
		"suite": hc.Suite,
		"note":  "Alle Bytes hex-kodiert, sofern nicht anders angegeben. Erzeugt von server/pkg/hubcrypto/vectors (go test prüft, dass diese Datei aktuell ist).",
		"identity": map[string]any{
			"sign_seed": h(idSeed), "sign_pk": h(idSignPK),
			"enc_sk": h(idEncSK), "enc_pk": h(idEncPK),
			"fingerprint":         h(hc.Fingerprint(idSignPK, idEncPK)),
			"fingerprint_display": hc.FormatFingerprint(hc.Fingerprint(idSignPK, idEncPK)),
			"sign_pk_b64u":        hc.B64(idSignPK),
		},
		"hkdf": map[string]any{
			"ikm": h(symKey), "salt": "", "info": "mai-hub-1/link", "length": 32,
			"okm": h(hc.HKDF(symKey, nil, "mai-hub-1/link", 32)),
		},
		"seal_sym": map[string]any{
			"key": h(symKey), "nonce": h(nonce), "aad_utf8": string(aad), "plaintext_utf8": string(plain),
			"sealed": h(must(hc.SealSymNonce(symKey, nonce, plain, aad))),
		},
		"device_cert": map[string]any{
			"device_seed": h(devSeed), "device_pk": h(devPK), "issued_at": issued, "app": "budget",
			"msg": h(certMsg), "cert": h(ed25519.Sign(idSign, certMsg)),
		},
		"auth": map[string]any{
			"challenge": h(challenge), "msg": h(hc.AuthMsg(challenge)), "signature": h(ed25519.Sign(dev, hc.AuthMsg(challenge))),
		},
		"wrap": map[string]any{
			"space_id": spaceID, "epoch": 1, "recipient_user_id": userID, "space_key": h(spaceKey),
			"ephemeral_sk": h(esk), "nonce": h(nonce), "context": wrapCtx,
			"wrapped": h(wrapped), "sig_msg": h(hc.WrapSigMsg(wrapCtx, wrapped)), "signature": h(wrapSig),
		},
		"record": map[string]any{
			"space_id": spaceID, "space_key_epoch1": h(spaceKey), "collection": "transaction", "key": "7b0e4c2a",
			"record_id_key": h(idKey), "record_id": recID, "epoch": 1, "aad_utf8": string(recAAD),
			"nonce": h(nonce), "plaintext_utf8": string(recPlain),
			"ciphertext": h(must(hc.SealSymNonce(spaceKey, nonce, recPlain, recAAD))),
		},
		"recovery": map[string]any{
			"recovery_key": h(rk), "display": hc.FormatRecoveryKey(rk),
			"auth_pk": h(recAuth.Public().(ed25519.PublicKey)), "enc_key": h(recEnc),
		},
		"link": map[string]any{
			"link_secret": h(linkSecret), "key": h(hc.HKDF(linkSecret, nil, hc.InfoLink, 32)),
		},
		"hlc": map[string]any{
			"steps": []map[string]any{
				{"op": "next", "now_ms": 1767225600000, "result": hlc1},
				{"op": "next", "now_ms": 1767225600000, "result": hlc2},
				{"op": "observe", "remote": hlc2 + 100},
				{"op": "next", "now_ms": 1767225599000, "result": hlc3},
			},
		},
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}
