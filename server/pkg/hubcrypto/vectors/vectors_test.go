package vectors

import (
	"bytes"
	"os"
	"testing"
)

const path = "../../../../docs/test-vectors.json"

// Die Prüfwerte im Repo müssen dem Code entsprechen.
// Neu schreiben: UPDATE_VECTORS=1 go test ./pkg/hubcrypto/vectors/
func TestVectorsUpToDate(t *testing.T) {
	got := Generate()
	if os.Getenv("UPDATE_VECTORS") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (UPDATE_VECTORS=1 setzen)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("docs/test-vectors.json ist veraltet: UPDATE_VECTORS=1 go test ./pkg/hubcrypto/vectors/")
	}
}
