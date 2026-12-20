package clientconfig

import (
	"strings"
	"testing"
	"time"
)

// Issue #29: versiegelte Wipe-Anweisung mit Einmal-Kennung.
func TestSealWipeRundlauf(t *testing.T) {
	tok := token(t)
	at := time.Unix(1_797_000_000, 0)
	data, id, err := SealWipe(tok, WipeAll, at)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "w-") || len(id) < 16 || len(id) > 64 {
		t.Fatalf("Kennung %q", id)
	}
	w, err := OpenWipe(tok, data)
	if err != nil {
		t.Fatal(err)
	}
	if w.Version != WipeVersion || w.Wipe.Scope != WipeAll || w.ID != id || w.Issued != at.Unix() {
		t.Fatalf("%+v", w)
	}
	// Der Relay kann den Inhalt nicht lesen: Rahmen ohne Klartext.
	if strings.Contains(string(data), id) || strings.Contains(string(data), "all") {
		t.Fatal("Klartext im versiegelten Rahmen")
	}
	if _, err := ParseSealed(data); err != nil {
		t.Fatal(err)
	}
	// Fremdes Token: nichts.
	if _, err := OpenWipe(token(t), data); err == nil {
		t.Fatal("fremdes Token geöffnet")
	}
	// Keine Config: Open lehnt ab.
	if _, err := Open(tok, data); err == nil {
		t.Fatal("Wipe als Config geöffnet")
	}
}

func TestSealWipeKennungEinmalig(t *testing.T) {
	tok := token(t)
	_, a, _ := SealWipe(tok, WipeManaged, time.Now())
	_, b, _ := SealWipe(tok, WipeManaged, time.Now())
	if a == b {
		t.Fatal("Kennungen gleich")
	}
}

func TestSealWipeUngueltig(t *testing.T) {
	tok := token(t)
	for _, s := range []string{"", "ALL", "alles"} {
		if _, _, err := SealWipe(tok, s, time.Now()); err == nil {
			t.Errorf("Umfang %q angenommen", s)
		}
	}
	if _, _, err := SealWipe("kurz", WipeAll, time.Now()); err == nil {
		t.Error("ungültiges Token angenommen")
	}
	// Eine versiegelte Config ist keine Wipe-Anweisung.
	cfg, err := Seal(tok, []byte(`{"version":1,"dav":[{"id":"d","name":"D","url":"https://dav.example.org/","username":"a","password":"p"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWipe(tok, cfg); err == nil {
		t.Fatal("Config als Wipe geöffnet")
	}
}
