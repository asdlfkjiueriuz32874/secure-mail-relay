package clientconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Synthetische Zugangsdaten, zur Laufzeit erzeugt.
func pw(t *testing.T) string {
	t.Helper()
	return "pw-" + strings.ReplaceAll(t.Name(), "/", "-")
}

func gueltig(t *testing.T) string {
	return `{"version":1,
 "accounts":[{"id":"alice-mail","name":"Alice","email":"alice@example.org","username":"alice","password":"` + pw(t) + `",
   "imap":{"host":"imap.example.org","port":993,"security":"tls"},
   "smtp":{"host":"smtp.example.org","port":587,"security":"starttls"}}],
 "dav":[{"id":"alice-dav","name":"Kalender","url":"https://dav.example.org/","username":"alice","password":"` + pw(t) + `"}]}`
}

func TestGueltig(t *testing.T) {
	c, err := Parse([]byte(gueltig(t)))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Accounts) != 1 || len(c.Dav) != 1 || c.Accounts[0].SMTP.Port != 587 {
		t.Fatalf("%+v", c)
	}
}

func TestUngueltig(t *testing.T) {
	ersetze := func(alt, neu string) string { return strings.Replace(gueltig(t), alt, neu, 1) }
	faelle := map[string]string{
		"version":          ersetze(`"version":1`, `"version":2`),
		"unbekanntes Feld": ersetze(`"version":1`, `"version":1,"extra":true`),
		"nachgestellt":     gueltig(t) + `{}`,
		"kein JSON":        `version=1`,
		"leer":             `{"version":1,"accounts":[],"dav":[]}`,
		"id doppelt":       ersetze(`"alice-dav"`, `"alice-mail"`),
		"id Zeichen":       ersetze(`"alice-mail"`, `"Alice Mail"`),
		"security":         ersetze(`"starttls"`, `"none"`),
		"port":             ersetze(`993`, `0`),
		"host":             ersetze(`imap.example.org`, `imap example.org`),
		"http statt https": ersetze(`https://dav.example.org/`, `http://dav.example.org/`),
		"url mit Nutzer":   ersetze(`https://dav.example.org/`, `https://u:p@dav.example.org/`),
		"email":            ersetze(`alice@example.org`, `alice`),
		"passwort fehlt":   strings.Replace(gueltig(t), `"password":"`+pw(t)+`"`, `"password":""`, 1),
		"steuerzeichen":    ersetze(`"name":"Alice"`, `"name":"Ali\nce"`),
	}
	for name, data := range faelle {
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("%s: erwartet Fehler", name)
		} else if strings.Contains(err.Error(), pw(t)) {
			t.Errorf("%s: Fehlertext enthält das Passwort", name)
		}
	}
	if _, err := Parse(make([]byte, MaxBytes+1)); err == nil {
		t.Error("zu groß: erwartet Fehler")
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "alice.json")
	if err := os.WriteFile(p, []byte(gueltig(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(filepath.Join(dir, "fehlt.json")); err == nil {
		t.Fatal("fehlende Datei: erwartet Fehler")
	}
}

// Das Beispiel im Repo bleibt gültig.
func TestBeispielDatei(t *testing.T) {
	if _, _, err := Load("../../deploy/client-config.example.json"); err != nil {
		t.Fatal(err)
	}
}

// Regressionstest (Issue #14): Eine Config nur mit dav wird mit
// "accounts":[] ausgeliefert, nicht mit null.
func TestLeereListenStattNull(t *testing.T) {
	for name, data := range map[string]string{
		"nur dav":       `{"version":1,"dav":[{"id":"w","name":"W","url":"https://dav.example.org/","username":"u","password":"` + pw(t) + `"}]}`,
		"accounts null": `{"version":1,"accounts":null,"dav":[{"id":"w","name":"W","url":"https://dav.example.org/","username":"u","password":"` + pw(t) + `"}]}`,
	} {
		c, err := Parse([]byte(data))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), `"accounts":[]`) || strings.Contains(string(out), "null") {
			t.Fatalf("%s: %s", name, strings.ReplaceAll(string(out), pw(t), "***"))
		}
	}
	if _, err := Parse([]byte(strings.Replace(gueltig(t), `"dav":[`, `"daX":[`, 1))); err == nil {
		t.Fatal("unbekanntes Feld muss abgelehnt werden")
	}
}
