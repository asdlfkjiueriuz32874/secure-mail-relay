package clientconfig

import (
	"encoding/json"
	"strings"
	"testing"
)

// Issue #22: Aliase je Account in smc-config.v3.
func cfg(version int, aliases string) string {
	a := ""
	if aliases != "" {
		a = `,"aliases":` + aliases
	}
	return `{"version":` + itoa(version) + `,"accounts":[{"id":"alice-mail","name":"Alice","email":"alice@example.org",` +
		`"username":"alice","password":"p","imap":{"host":"imap.example.org","port":993,"security":"tls"},` +
		`"smtp":{"host":"smtp.example.org","port":465,"security":"tls"}` + a + `}]}`
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestAliaseGueltig(t *testing.T) {
	c, err := Parse([]byte(cfg(3, `[{"email":"info@example.org","name":"Info"},{"email":"support@example.org"}]`)))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Accounts[0].Aliases) != 2 || c.Accounts[0].Aliases[1].Name != "" {
		t.Fatalf("%+v", c.Accounts[0].Aliases)
	}
	// Version 3 ohne Aliase und Version 1 ohne Aliase bleiben gültig.
	for _, v := range []int{1, 3} {
		if _, err := Parse([]byte(cfg(v, ""))); err != nil {
			t.Fatalf("version %d: %v", v, err)
		}
	}
	// Ausgabe von Version 1 unverändert: kein Feld "aliases".
	c1, _ := Parse([]byte(cfg(1, "")))
	out, _ := json.Marshal(c1)
	if strings.Contains(string(out), "aliases") {
		t.Fatalf("v1 enthält aliases: %s", out)
	}
}

func TestAliaseUngueltig(t *testing.T) {
	many := make([]string, 21)
	for i := range many {
		many[i] = `{"email":"a` + itoa(i) + `@example.org"}`
	}
	for name, doc := range map[string]string{
		"in Version 1":        cfg(1, `[{"email":"info@example.org"}]`),
		"leere Liste in v1":   cfg(1, `[]`),
		"keine Adresse":       cfg(3, `[{"email":"kaputt"}]`),
		"leer":                cfg(3, `[{"email":""}]`),
		"doppelt":             cfg(3, `[{"email":"info@example.org"},{"email":"INFO@example.org"}]`),
		"gleich Kontoadresse": cfg(3, `[{"email":"Alice@example.org"}]`),
		"Name zu lang":        cfg(3, `[{"email":"info@example.org","name":"`+strings.Repeat("x", 101)+`"}]`),
		"Steuerzeichen":       cfg(3, `[{"email":"info@example.org","name":"a\u0007b"}]`),
		"unbekanntes Feld":    cfg(3, `[{"email":"info@example.org","x":1}]`),
		"zu viele":            cfg(3, "["+strings.Join(many, ",")+"]"),
		"Version 4":           cfg(4, ""),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
}
