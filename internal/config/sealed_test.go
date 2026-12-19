package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/clientconfig"
)

const plainCfg = `{"version":1,"accounts":[{"id":"a-mail","name":"A","email":"a@example.org","username":"a","password":"synthetisch-a",
 "imap":{"host":"imap.example.org","port":993,"security":"tls"},"smtp":{"host":"smtp.example.org","port":465,"security":"tls"}}],"dav":[]}`

// Issue #24: verschlüsselte und Klartext-Configs werden beim Start geprüft;
// Klartext wird gemeldet, defekte verschlüsselte Dateien sind ein Startfehler.
func TestConfigsVerschluesseltUndKlartext(t *testing.T) {
	dir := t.TempDir()
	tokA, _ := auth.NewToken()
	tokB, _ := auth.NewToken()
	sealed, err := clientconfig.Seal(tokA, []byte(plainCfg))
	if err != nil {
		t.Fatal(err)
	}
	enc := filepath.Join(dir, "a.json")
	plain := filepath.Join(dir, "b.json")
	_ = os.WriteFile(enc, sealed, 0o600)
	_ = os.WriteFile(plain, []byte(plainCfg), 0o600)
	cfg := func(a, b string) string {
		return `{"listen":"127.0.0.1:8080","tokens":[{"name":"a","sha256":"` + auth.Hash(tokA) + `"},{"name":"b","sha256":"` + auth.Hash(tokB) + `"}],
 "configs":{"a":"` + a + `","b":"` + b + `"}}`
	}
	c, err := Load(write(t, cfg(enc, plain)))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.PlaintextConfigs(); !reflect.DeepEqual(got, []string{"b"}) {
		t.Fatalf("klartext: %v", got)
	}
	kaputt := filepath.Join(dir, "kaputt.json")
	_ = os.WriteFile(kaputt, []byte(strings.Replace(string(sealed), `"version":4`, `"version":2`, 1)), 0o600)
	if _, err := Load(write(t, cfg(kaputt, plain))); err == nil {
		t.Fatal("defekte verschlüsselte config beim start angenommen")
	}
}
