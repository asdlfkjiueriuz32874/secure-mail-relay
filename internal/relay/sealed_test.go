package relay

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/clientconfig"
)

// sealedConfig legt eine für tok verschlüsselte Config an (Issue #24).
func sealedConfig(t *testing.T, tok, name, secret string) string {
	t.Helper()
	plain, err := os.ReadFile(clientConfig(t, name, secret))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := clientconfig.Seal(tok, plain)
	if err != nil {
		t.Fatal(err)
	}
	p := t.TempDir() + "/" + name + ".sealed.json"
	if err := os.WriteFile(p, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Verschlüsselte Config: unverändert ausgeliefert, nur mit dem eigenen
// Token lesbar; Klartext-Config übergangsweise weiter als v1.
func TestConfigVerschluesseltUndKlartext(t *testing.T) {
	tokA, _ := auth.NewToken()
	tokB, _ := auth.NewToken()
	geheimA, _ := auth.NewToken()
	geheimB, _ := auth.NewToken()
	e := newEnv(t, func(o *Options) {
		o.Tokens, _ = auth.NewStore([]auth.Entry{
			{Name: "alice", SHA256: auth.Hash(tokA)},
			{Name: "bob", SHA256: auth.Hash(tokB)},
		})
		o.Configs = map[string]string{
			"alice": sealedConfig(t, tokA, "alice", geheimA),
			"bob":   clientConfig(t, "bob", geheimB),
		}
	})
	resp, body := e.getConfig(tokA)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("verschlüsselt: %d %v", resp.StatusCode, resp.Header)
	}
	if strings.Contains(string(body), geheimA) || strings.Contains(string(body), "alice@example.org") {
		t.Fatal("klartext in der antwort")
	}
	var s clientconfig.Sealed
	if err := json.Unmarshal(body, &s); err != nil || !s.Encrypted || s.Version != 4 {
		t.Fatalf("rahmen: %+v %v", s, err)
	}
	c, err := clientconfig.Open(tokA, body)
	if err != nil || c.Accounts[0].Password != geheimA {
		t.Fatalf("entschlüsseln: %+v %v", c, err)
	}
	if _, err := clientconfig.Open(tokB, body); err == nil {
		t.Fatal("fremdes token entschlüsselt")
	}
	// Klartext (übergangsweise): v1 wie bisher, ohne neues Feld.
	resp, body = e.getConfig(tokB)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"version":1`) || strings.Contains(string(body), "encrypted") {
		t.Fatalf("klartext: %d %s", resp.StatusCode, body)
	}
	log := e.logbuf.String()
	for _, x := range []string{geheimA, geheimB, tokA, tokB, s.Ciphertext, s.Salt, s.Nonce} {
		if strings.Contains(log, x) {
			t.Fatal("log enthält token, geheimnis oder verschlüsselten inhalt")
		}
	}
	if !strings.Contains(log, "verschluesselt=true") || !strings.Contains(log, "verschluesselt=false") {
		t.Fatal("verschlüsselung nicht protokolliert")
	}
}

// Negativfall: Eine defekte verschlüsselte Datei wird nie als Klartext
// ausgeliefert, sondern mit 500 abgelehnt.
func TestConfigVerschluesseltDefekt(t *testing.T) {
	tok, _ := auth.NewToken()
	p := sealedConfig(t, tok, "alice", "geheim-alice")
	data, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(data), `"alg":"`, `"alg":"x`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) {
		o.Tokens, _ = auth.NewStore([]auth.Entry{{Name: "alice", SHA256: auth.Hash(tok)}})
		o.Configs = map[string]string{"alice": p}
	})
	if resp, _ := e.getConfig(tok); resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("defekt: %d", resp.StatusCode)
	}
}
