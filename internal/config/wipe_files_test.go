package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/clientconfig"
)

// Issue #29: wipe_files verweist je Wipe-Token auf eine versiegelte Anweisung.
func TestWipeFiles(t *testing.T) {
	tokB, _ := auth.NewToken()
	dir := t.TempDir()
	sealed, _, err := clientconfig.SealWipe(tokB, "all", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ok := filepath.Join(dir, "wipe-b.json")
	if err := os.WriteFile(ok, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	klar := filepath.Join(dir, "klar.json")
	if err := os.WriteFile(klar, []byte(`{"version":1,"dav":[{"id":"d","name":"D","url":"https://dav.example.org/","username":"a","password":"p"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := func(extra string) string {
		return `{"listen":"127.0.0.1:8080","tokens":[{"name":"a","sha256":"` + auth.Hash("x") + `"},{"name":"b","sha256":"` + auth.Hash(tokB) + `"}]` + extra + `}`
	}
	c, err := Load(write(t, cfg(`,"wipe":{"a":"managed","b":"all"},"wipe_files":{"b":"`+ok+`"}`)))
	if err != nil || c.WipeFiles["b"] != ok {
		t.Fatalf("gültig: %v", err)
	}
	if got := c.UnsealedWipes(); !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("ohne versiegelte Anweisung: %v", got)
	}
	for _, b := range []string{
		`,"wipe_files":{"b":"` + ok + `"}`,                                // kein wipe-Eintrag
		`,"wipe":{"b":"all"},"wipe_files":{"b":""}`,                       // Pfad fehlt
		`,"wipe":{"b":"all"},"wipe_files":{"b":"` + klar + `"}`,           // nicht versiegelt
		`,"wipe":{"b":"all"},"wipe_files":{"b":"` + dir + `/fehlt.json"}`, // fehlt
	} {
		if _, err := Load(write(t, cfg(b))); err == nil {
			t.Errorf("ungültig angenommen: %s", b)
		}
	}
}
