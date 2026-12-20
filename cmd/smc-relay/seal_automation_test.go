package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/clientconfig"
)

// Issue #26: Token aus der Umgebung, Config von stdin, Ergebnis auf stdout.
func umgebung(t *testing.T, env map[string]string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	altOut, altEnv := stdout, getenv
	stdout = &buf
	getenv = func(k string) string { return env[k] }
	t.Cleanup(func() { stdout, getenv = altOut, altEnv })
	return &buf
}

func TestSealAutomatisierung(t *testing.T) {
	tok, _ := auth.NewToken()
	out := umgebung(t, map[string]string{"SMC_RELAY_TOKEN": tok})
	if err := seal([]string{"-in", "-", "-out", "-"}, strings.NewReader(plainCfg)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "synthetisch-a") || strings.Contains(out.String(), tok) {
		t.Fatal("klartext oder token auf stdout")
	}
	c, err := clientconfig.Open(tok, bytes.TrimSpace(out.Bytes()))
	if err != nil || c.Accounts[0].Password != "synthetisch-a" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestSealTokenAusEigenerVariableUndDatei(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "klartext.json")
	ziel := filepath.Join(dir, "a.json")
	_ = os.WriteFile(in, []byte(plainCfg), 0o600)
	tok, _ := auth.NewToken()
	umgebung(t, map[string]string{"CI_RELAY_TOKEN": tok})
	// stdin wird nicht gelesen, wenn die Variable gesetzt ist.
	if err := seal([]string{"-in", in, "-out", ziel, "-token-env", "CI_RELAY_TOKEN"}, strings.NewReader("falsch\n")); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(ziel)
	if _, err := clientconfig.Open(tok, data); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(ziel)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("rechte %v", st.Mode())
	}
}

// Negativfälle: Config von stdin ohne Token in der Umgebung, leere
// Variable, leerer Variablenname, ungültige Config, zu große Eingabe.
func TestSealAutomatisierungFehler(t *testing.T) {
	tok, _ := auth.NewToken()
	out := umgebung(t, map[string]string{"LEER": "  "})
	if err := seal([]string{"-in", "-", "-out", "-"}, strings.NewReader(plainCfg)); err == nil || !strings.Contains(err.Error(), "SMC_RELAY_TOKEN") {
		t.Fatalf("ohne token angenommen: %v", err)
	}
	if err := seal([]string{"-in", "-", "-out", "-", "-token-env", "LEER"}, strings.NewReader(plainCfg)); err == nil {
		t.Fatal("leere variable angenommen")
	}
	if err := seal([]string{"-in", "-", "-out", "-", "-token-env", ""}, strings.NewReader(plainCfg)); err == nil {
		t.Fatal("leerer variablenname angenommen")
	}
	umgebung(t, map[string]string{"SMC_RELAY_TOKEN": tok})
	if err := seal([]string{"-in", "-", "-out", "-"}, strings.NewReader(`{"version":1}`)); err == nil {
		t.Fatal("ungültige config verschlüsselt")
	}
	zuGross := strings.Repeat(" ", clientconfig.MaxBytes+10) + plainCfg
	if err := seal([]string{"-in", "-", "-out", "-"}, strings.NewReader(zuGross)); err == nil {
		t.Fatal("zu große eingabe angenommen")
	}
	if out.Len() != 0 {
		t.Fatal("bei fehlern etwas auf stdout geschrieben")
	}
}

func TestTokenSealVonStdinNichtAufStdout(t *testing.T) {
	if err := token([]string{"-name", "a", "-seal", "-", "-out", "-"}); err == nil {
		t.Fatal("-out - bei token angenommen")
	}
}
