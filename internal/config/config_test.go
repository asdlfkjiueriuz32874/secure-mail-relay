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
		// allow_plain_http nicht zusammen mit TLS, Adresse weiter geprüft.
		`{"listen":":8443","allow_plain_http":true,"tls_cert":"x","tls_key":"y","tokens":[{"name":"a","sha256":"` + h + `"}]}`,
		`{"listen":"kein-port","allow_plain_http":true,"tokens":[{"name":"a","sha256":"` + h + `"}]}`,
		`{"listen":":8080","allow_plain_http":"ja","tokens":[{"name":"a","sha256":"` + h + `"}]}`,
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

// Issue #16: Klartext auf allen Schnittstellen nur mit allow_plain_http.
func TestAllowPlainHTTP(t *testing.T) {
	h := auth.Hash("x")
	tok := `"tokens":[{"name":"a","sha256":"` + h + `"}]`
	for _, listen := range []string{":8080", "0.0.0.0:8080", "10.0.0.5:8080"} {
		if _, err := Load(write(t, `{"listen":"`+listen+`",`+tok+`}`)); err == nil {
			t.Errorf("ohne allow_plain_http angenommen: %s", listen)
		}
		c, err := Load(write(t, `{"listen":"`+listen+`","allow_plain_http":true,`+tok+`}`))
		if err != nil {
			t.Fatalf("%s: %v", listen, err)
		}
		if !c.PlainOnNetwork() {
			t.Errorf("Warnung fehlt für %s", listen)
		}
	}
	c, err := Load(write(t, `{"listen":"127.0.0.1:8080",`+tok+`}`))
	if err != nil || c.PlainOnNetwork() || c.AllowPlainHTTP {
		t.Fatalf("Loopback ohne Einstellung: %v %+v", err, c)
	}
}
