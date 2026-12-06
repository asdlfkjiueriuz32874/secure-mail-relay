package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
)

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	h := auth.Hash("x")
	c, err := Load(write(t, `{"listen":"127.0.0.1:8080","tokens":[{"name":"a","sha256":"`+h+`"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxPerToken != 20 || len(c.AllowedPorts) != 5 || c.AuthFailPerMinute != 30 {
		t.Fatalf("Standardwerte fehlen: %+v", c)
	}
	bad := []string{
		`{"listen":"127.0.0.1:8080","tokens":[]}`,
		`{"listen":"0.0.0.0:8080","tokens":[{"name":"a","sha256":"` + h + `"}]}`,
		`{"listen":"127.0.0.1:8080","tls_cert":"x","tokens":[{"name":"a","sha256":"` + h + `"}]}`,
		`{"listen":"127.0.0.1:8080","idle_timeout":"10s","tokens":[{"name":"a","sha256":"` + h + `"}]}`,
		`{"listen":"127.0.0.1:8080","allowd_ports":[1],"tokens":[{"name":"a","sha256":"` + h + `"}]}`,
		`{"listen":"127.0.0.1:8080","allowed_ports":[0],"tokens":[{"name":"a","sha256":"` + h + `"}]}`,
		`{"listen":"127.0.0.1:8080","max_per_token":10,"max_total":5,"tokens":[{"name":"a","sha256":"` + h + `"}]}`,
		`{"listen":"127.0.0.1:8080","auth_fail_per_minute":-1,"tokens":[{"name":"a","sha256":"` + h + `"}]}`,
		`{"listen":"127.0.0.1:8080","auth_fail_per_minute":10001,"tokens":[{"name":"a","sha256":"` + h + `"}]}`,
	}
	for _, b := range bad {
		if _, err := Load(write(t, b)); err == nil {
			t.Errorf("ungültig angenommen: %s", b)
		}
	}
	off, err := Load(write(t, `{"listen":"127.0.0.1:8080","auth_fail_per_minute":0,"tokens":[{"name":"a","sha256":"`+h+`"}]}`))
	if err != nil || off.AuthFailPerMinute != 0 {
		t.Errorf("auth_fail_per_minute 0 (aus): %v", err)
	}
	if _, err := Load(write(t, `{"listen":"127.0.0.1:8080","idle_timeout":120,"tokens":[{"name":"a","sha256":"`+h+`"}]}`)); err == nil || !strings.Contains(err.Error(), "Zeichenkette") {
		t.Errorf("Dauer als Zahl: %v", err)
	}
}

func TestConfigs(t *testing.T) {
	h := auth.Hash("x")
	dir := t.TempDir()
	ok := filepath.Join(dir, "a.json")
	kaputt := filepath.Join(dir, "kaputt.json")
	if err := os.WriteFile(ok, []byte(`{"version":1,"dav":[{"id":"d","name":"D","url":"https://dav.example.org/","username":"a","password":"p"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kaputt, []byte(`{"version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := func(configs string) string {
		return `{"listen":"127.0.0.1:8080","tokens":[{"name":"a","sha256":"` + h + `"}],"configs":` + configs + `}`
	}
	c, err := Load(write(t, cfg(`{"a":"`+ok+`"}`)))
	if err != nil || c.Configs["a"] != ok {
		t.Fatalf("gültige configs: %v", err)
	}
	for _, b := range []string{
		`{"unbekannt":"` + ok + `"}`,
		`{"a":""}`,
		`{"a":"` + kaputt + `"}`,
		`{"a":"` + filepath.Join(dir, "fehlt.json") + `"}`,
	} {
		if _, err := Load(write(t, cfg(b))); err == nil {
			t.Errorf("ungültig angenommen: %s", b)
		}
	}
}
