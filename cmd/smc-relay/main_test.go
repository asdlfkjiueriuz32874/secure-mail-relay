package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/clientconfig"
)

const plainCfg = `{"version":1,"accounts":[{"id":"a-mail","name":"A","email":"a@example.org","username":"a","password":"synthetisch-a",
 "imap":{"host":"imap.example.org","port":993,"security":"tls"},"smtp":{"host":"smtp.example.org","port":465,"security":"tls"}}],"dav":[]}`

// „smc-relay seal“: Token über stdin, Zieldatei neu mit 0600, nie
// überschreiben, Klartext vorher geprüft (Issue #24).
func TestSeal(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "klartext.json")
	out := filepath.Join(dir, "a.config.json")
	if err := os.WriteFile(in, []byte(plainCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	tok, _ := auth.NewToken()
	if err := seal([]string{"-in", in, "-out", out}, strings.NewReader(tok+"\n")); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(out)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("rechte: %v %v", st, err)
	}
	data, _ := os.ReadFile(out)
	if strings.Contains(string(data), "synthetisch-a") {
		t.Fatal("klartext in der zieldatei")
	}
	if c, err := clientconfig.Open(tok, data); err != nil || c.Accounts[0].Password != "synthetisch-a" {
		t.Fatalf("%+v %v", c, err)
	}
	// Negativfälle: vorhandene Zieldatei, fehlendes Token, ungültiger Klartext.
	if err := seal([]string{"-in", in, "-out", out}, strings.NewReader(tok+"\n")); err == nil {
		t.Fatal("zieldatei überschrieben")
	}
	if err := seal([]string{"-in", in, "-out", filepath.Join(dir, "x.json")}, strings.NewReader("\n")); err == nil {
		t.Fatal("ohne token verschlüsselt")
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"version":1}`), 0o600)
	if err := seal([]string{"-in", bad, "-out", filepath.Join(dir, "y.json")}, strings.NewReader(tok+"\n")); err == nil {
		t.Fatal("ungültige config verschlüsselt")
	}
	if _, err := os.Stat(filepath.Join(dir, "y.json")); err == nil {
		t.Fatal("zieldatei trotz fehler angelegt")
	}
	if err := seal([]string{"-in", in}, strings.NewReader(tok+"\n")); err == nil {
		t.Fatal("ohne -out angenommen")
	}
}

func TestTokenMitSeal(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "klartext.json")
	_ = os.WriteFile(in, []byte(plainCfg), 0o600)
	if err := token([]string{"-name", "a", "-seal", in}); err == nil {
		t.Fatal("-seal ohne -out angenommen")
	}
	out := filepath.Join(dir, "a.json")
	if err := token([]string{"-name", "a", "-seal", in, "-out", out}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(out)
	if _, err := clientconfig.ParseSealed(data); err != nil {
		t.Fatal(err)
	}
}
