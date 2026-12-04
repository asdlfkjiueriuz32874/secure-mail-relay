package auth

import (
	"net/http"
	"testing"
)

func TestStore(t *testing.T) {
	tok, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) != 43 {
		t.Fatalf("Länge %d", len(tok))
	}
	other, _ := NewToken()
	s, err := NewStore([]Entry{{Name: "laptop", SHA256: Hash(tok)}, {Name: "handy", SHA256: Hash(other)}})
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := s.Check(tok); !ok || n != "laptop" {
		t.Fatalf("gültiges Token abgelehnt: %q %v", n, ok)
	}
	for _, bad := range []string{"", "x", tok + "x", tok[:42], Hash(tok)} {
		if _, ok := s.Check(bad); ok {
			t.Fatalf("ungültiges Token angenommen: %q", bad)
		}
	}
}

func TestStoreValidierung(t *testing.T) {
	tok, _ := NewToken()
	h := Hash(tok)
	for _, entries := range [][]Entry{
		nil,
		{{Name: "", SHA256: h}},
		{{Name: "a", SHA256: "abc"}},
		{{Name: "a", SHA256: h}, {Name: "b", SHA256: h}},
		{{Name: "a", SHA256: h}, {Name: "a", SHA256: Hash("y")}},
	} {
		if _, err := NewStore(entries); err == nil {
			t.Fatalf("ungültige Konfiguration angenommen: %+v", entries)
		}
	}
}

func TestFromRequest(t *testing.T) {
	r, _ := http.NewRequest("GET", "/", nil)
	if FromRequest(r) != "" {
		t.Fatal("ohne Kopfzeile")
	}
	r.Header.Set("Authorization", "Basic abc")
	if FromRequest(r) != "" {
		t.Fatal("Basic ist kein Bearer")
	}
	r.Header.Set("Authorization", "bearer  abc ")
	if FromRequest(r) != "abc" {
		t.Fatal("Bearer nicht erkannt")
	}
}
