package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
)

// Issue #20: Wipe-Einträge in config.json.
func TestWipe(t *testing.T) {
	h := auth.Hash("x")
	ok := filepath.Join(t.TempDir(), "a.json")
	if err := os.WriteFile(ok, []byte(`{"version":1,"dav":[{"id":"d","name":"D","url":"https://dav.example.org/","username":"a","password":"p"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := func(extra string) string {
		return `{"listen":"127.0.0.1:8080","tokens":[{"name":"a","sha256":"` + h + `"},{"name":"b","sha256":"` + auth.Hash("y") + `"}]` + extra + `}`
	}
	c, err := Load(write(t, cfg(`,"configs":{"a":"`+ok+`"},"wipe":{"b":"all"}`)))
	if err != nil || c.Wipe["b"] != "all" {
		t.Fatalf("gültiger wipe: %v", err)
	}
	if c, err := Load(write(t, cfg(`,"wipe":{"a":"managed"}`))); err != nil || c.Wipe["a"] != "managed" {
		t.Fatalf("managed: %v", err)
	}
	for _, b := range []string{
		`,"wipe":{"unbekannt":"all"}`,
		`,"wipe":{"a":"alles"}`,
		`,"wipe":{"a":""}`,
		`,"wipe":{"a":1}`,
		// Config und Wipe zugleich: Config muss erst entfernt sein.
		`,"configs":{"a":"` + ok + `"},"wipe":{"a":"managed"}`,
	} {
		if _, err := Load(write(t, cfg(b))); err == nil {
			t.Errorf("ungültig angenommen: %s", b)
		}
	}
}
