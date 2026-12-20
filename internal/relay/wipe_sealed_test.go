package relay

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/clientconfig"
)

// Issue #29: Mit wipe_files liefert der Relay die versiegelte Anweisung
// unverändert aus; ohne Eintrag weiter die Klartext-Anweisung.
func TestWipeVersiegelt(t *testing.T) {
	tokA, _ := auth.NewToken()
	tokB, _ := auth.NewToken()
	sealed, id, err := clientconfig.SealWipe(tokA, "all", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "wipe.json")
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) {
		o.Tokens, _ = auth.NewStore([]auth.Entry{
			{Name: "alice", SHA256: auth.Hash(tokA)},
			{Name: "bob", SHA256: auth.Hash(tokB)},
		})
		o.Wipe = map[string]string{"alice": "all", "bob": "managed"}
		o.WipeFiles = map[string]string{"alice": path}
	})
	resp, body := e.getConfig(tokA)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	w, err := clientconfig.OpenWipe(tokA, body)
	if err != nil || w.ID != id || w.Wipe.Scope != "all" {
		t.Fatalf("ausgeliefert: %v %+v", err, w)
	}
	// Ohne versiegelte Datei: Klartext wie bisher (ältere Clients).
	resp, body = e.getConfig(tokB)
	if resp.StatusCode != http.StatusOK || string(body) != `{"version":2,"wipe":{"scope":"managed"}}` {
		t.Fatalf("bob: %d %s", resp.StatusCode, body)
	}
	log := e.logbuf.String()
	if !strings.Contains(log, "verschluesselt=true") || !strings.Contains(log, "verschluesselt=false") {
		t.Fatalf("Protokoll: %s", log)
	}
	for _, s := range []string{tokA, tokB, id} {
		if strings.Contains(log, s) {
			t.Fatal("Log enthält Token oder Kennung")
		}
	}
	// Datei inzwischen defekt: 500, nie Klartext-Ersatz.
	if err := os.WriteFile(path, []byte("kaputt"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, body = e.getConfig(tokA)
	if resp.StatusCode != http.StatusInternalServerError || strings.Contains(string(body), "wipe") {
		t.Fatalf("defekt: %d %s", resp.StatusCode, body)
	}
}
