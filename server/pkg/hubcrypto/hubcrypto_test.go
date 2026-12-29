package hubcrypto

import (
	"bytes"
	"testing"
)

func TestSealRoundTrip(t *testing.T) {
	key := RandomBytes(32)
	ct, err := SealSym(key, []byte("geheim"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := OpenSym(key, ct, []byte("aad"))
	if err != nil || string(pt) != "geheim" {
		t.Fatalf("%q %v", pt, err)
	}
	if _, err := OpenSym(key, ct, []byte("anders")); err == nil {
		t.Fatal("falsche AAD muss scheitern")
	}

	sk, pk := NewX25519()
	sealed, err := SealPK(pk, []byte("schlüssel"), "ctx")
	if err != nil {
		t.Fatal(err)
	}
	pt, err = OpenPK(sk, sealed, "ctx")
	if err != nil || string(pt) != "schlüssel" {
		t.Fatalf("%q %v", pt, err)
	}
	if _, err := OpenPK(sk, sealed, "anderer"); err == nil {
		t.Fatal("falscher Kontext muss scheitern")
	}
	// Punkt niedriger Ordnung (lauter Nullen) wird abgelehnt.
	if _, err := SealPK(make([]byte, 32), []byte("x"), "ctx"); err == nil {
		t.Fatal("Null-Schlüssel muss abgelehnt werden")
	}
}

func TestRecordIDDeterministic(t *testing.T) {
	k := RecordIDKey(bytes.Repeat([]byte{7}, 32), "spc_x")
	a, b := RecordID(k, "c", "1"), RecordID(k, "c", "1")
	if a != b || len(a) != 22 || a == RecordID(k, "c", "2") {
		t.Fatalf("%s %s", a, b)
	}
}

func TestHLC(t *testing.T) {
	var c HLC
	a := c.Next(1000)
	b := c.Next(1000)
	if b != a+1 {
		t.Fatal("Zähler muss steigen")
	}
	c.Observe(b + 50)
	if c.Next(10) <= b+50 {
		t.Fatal("fremde Zeit muss berücksichtigt werden")
	}
}

func TestRecoveryKeyFormat(t *testing.T) {
	rk := RandomBytes(32)
	back, err := ParseRecoveryKey(FormatRecoveryKey(rk))
	if err != nil || !bytes.Equal(back, rk) {
		t.Fatal(err)
	}
}
