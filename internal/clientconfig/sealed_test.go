package clientconfig

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
)

func token(t *testing.T) string {
	t.Helper()
	tok, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestSealOpenRundlauf(t *testing.T) {
	tok := token(t)
	sealed, err := Seal(tok, []byte(gueltig(t)))
	if err != nil {
		t.Fatal(err)
	}
	// Auf dem Relay steht kein Klartext: weder Passwort noch Adresse.
	if bytes.Contains(sealed, []byte(pw(t))) || bytes.Contains(sealed, []byte("alice@example.org")) {
		t.Fatal("klartext in der verschlüsselten config")
	}
	var probe map[string]any
	if err := json.Unmarshal(sealed, &probe); err != nil || probe["encrypted"] != true || probe["version"] != float64(4) {
		t.Fatalf("rahmen: %v %v", probe, err)
	}
	c, err := Open(tok, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if c.Accounts[0].Password != pw(t) || c.Dav[0].URL != "https://dav.example.org/" {
		t.Fatalf("%+v", c)
	}
	// Zweimal verschlüsselt: andere Salt/Nonce, anderer Block.
	again, _ := Seal(tok, []byte(gueltig(t)))
	if bytes.Equal(again, sealed) {
		t.Fatal("salt/nonce nicht zufällig")
	}
}

// Negativfälle: anderes Token, veränderte Daten, vertauschte Felder.
func TestOpenSchlaegtFehl(t *testing.T) {
	tok := token(t)
	sealed, err := Seal(tok, []byte(gueltig(t)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(token(t), sealed); err == nil {
		t.Fatal("fremdes token entschlüsselt")
	}
	var s Sealed
	_ = json.Unmarshal(sealed, &s)
	ct, _ := b64.DecodeString(s.Ciphertext)
	ct[len(ct)/2] ^= 1
	s.Ciphertext = b64.EncodeToString(ct)
	changed, _ := json.Marshal(s)
	if _, err := Open(tok, changed); err == nil {
		t.Fatal("veränderter ciphertext angenommen")
	}
	_ = json.Unmarshal(sealed, &s)
	n, _ := b64.DecodeString(s.Nonce)
	n[0] ^= 1
	s.Nonce = b64.EncodeToString(n)
	changed, _ = json.Marshal(s)
	if _, err := Open(tok, changed); err == nil {
		t.Fatal("veränderte nonce angenommen")
	}
	if _, err := Open("kein-token", sealed); err == nil {
		t.Fatal("ungültiges token angenommen")
	}
}

func TestSealPrueftKlartext(t *testing.T) {
	if _, err := Seal(token(t), []byte(`{"version":1,"accounts":[],"dav":[]}`)); err == nil {
		t.Fatal("leere config verschlüsselt")
	}
	if _, err := Seal(token(t), []byte(`{"version":1,"extra":1}`)); err == nil {
		t.Fatal("ungültige config verschlüsselt")
	}
	if _, err := Seal("zu-kurz", []byte(gueltig(t))); err == nil {
		t.Fatal("ungültiges token angenommen")
	}
}

func TestParseSealedStreng(t *testing.T) {
	sealed, err := Seal(token(t), []byte(gueltig(t)))
	if err != nil {
		t.Fatal(err)
	}
	ok := string(sealed)
	var s Sealed
	_ = json.Unmarshal(sealed, &s)
	faelle := map[string]string{
		"unbekanntes Feld": strings.Replace(ok, `"version":4`, `"version":4,"extra":1`, 1),
		"version":          strings.Replace(ok, `"version":4`, `"version":1`, 1),
		"encrypted false":  strings.Replace(ok, `"encrypted":true`, `"encrypted":false`, 1),
		"alg":              strings.Replace(ok, SealedAlg, "aes-gcm", 1),
		"salt kurz":        strings.Replace(ok, s.Salt, s.Salt[:10], 1),
		"nonce kurz":       strings.Replace(ok, s.Nonce, s.Nonce[:10], 1),
		"kein base64":      strings.Replace(ok, s.Ciphertext, "***", 1),
		"leer":             strings.Replace(ok, s.Ciphertext, "", 1),
		"nachgestellt":     ok + `{}`,
		"kein json":        "verschlüsselt",
		"zu groß":          strings.Repeat(" ", MaxSealedBytes+1),
	}
	for name, data := range faelle {
		if _, err := ParseSealed([]byte(data)); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
	if _, err := ParseSealed(sealed); err != nil {
		t.Fatal(err)
	}
}

// Testvektor für den Client (crates/mailkern/tests/relay_config_verschluesselt.rs):
// Token, Salt und Nonce sind feste, offensichtlich synthetische Muster
// (Bytes 0..31, 32..63, 64..87), kein echtes Token.
func vektor() (tok string, salt, nonce []byte) {
	raw := make([]byte, 32)
	salt = make([]byte, 32)
	nonce = make([]byte, 24)
	for i := range raw {
		raw[i] = byte(i)
		salt[i] = byte(32 + i)
	}
	for i := range nonce {
		nonce[i] = byte(64 + i)
	}
	return b64.EncodeToString(raw), salt, nonce
}

const vektorKlartext = `{"version":1,"accounts":[{"id":"alice-mail","name":"Alice","email":"alice@example.org","username":"alice","password":"synthetisch","imap":{"host":"imap.example.org","port":993,"security":"tls"},"smtp":{"host":"smtp.example.org","port":465,"security":"tls"}}],"dav":[]}`

const vektorCiphertext = "7w-UugVvGcFmw-f8zMc6xIooA20F_mgkEMAi4UDHquSjLmjVN09Rtf4NZ-UABgkjVPnOO4Ot-TtM9ifWszpFnX37KrdiiS8fkMqNx4QUMBHN_RUfSHIJ7bj4R5dNB3qKbAD4uBFnC4i_ZYWwMrsCP9BJCrqb2aKnrTaS9ck65g-cSC6rmAAc03h8nrpxy430vprUvp0h7sFAl0ZBlnNpfrN1nB-QgwbBcxZysQ0mLfCOGPWxj5xrbfcBvTM_0uv5iPY8pRLa5OQnmu_ktCq4js82e8E2pPB-zTHHIPczRHkO4JMM687PwUIl6QrhvWyK0lLPhedPWbsaQSxR26eLphZhGErKmbYEm0mCxopKzPjw_r2a-L0s_JREdbI"

func TestTestvektor(t *testing.T) {
	tok, salt, nonce := vektor()
	sealed, err := sealWith(tok, []byte(vektorKlartext), salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	var s Sealed
	if err := json.Unmarshal(sealed, &s); err != nil {
		t.Fatal(err)
	}
	if s.Ciphertext != vektorCiphertext {
		t.Fatalf("testvektor geändert: %s", s.Ciphertext)
	}
	c, err := Open(tok, sealed)
	if err != nil || c.Accounts[0].Password != "synthetisch" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestLoadFileErkenntBeides(t *testing.T) {
	dir := t.TempDir()
	tok := token(t)
	sealed, _ := Seal(tok, []byte(gueltig(t)))
	enc := filepath.Join(dir, "enc.json")
	plain := filepath.Join(dir, "plain.json")
	kaputt := filepath.Join(dir, "kaputt.json")
	_ = os.WriteFile(enc, sealed, 0o600)
	_ = os.WriteFile(plain, []byte(gueltig(t)), 0o600)
	_ = os.WriteFile(kaputt, []byte(strings.Replace(string(sealed), `"version":4`, `"version":5`, 1)), 0o600)
	f, err := LoadFile(enc)
	if err != nil || !f.Encrypted() || f.Plain != nil {
		t.Fatalf("verschlüsselt: %+v %v", f, err)
	}
	f, err = LoadFile(plain)
	if err != nil || f.Encrypted() || f.Plain == nil {
		t.Fatalf("klartext: %+v %v", f, err)
	}
	// "encrypted": true mit falschem Rahmen fällt nie auf Klartext zurück.
	if _, err := LoadFile(kaputt); err == nil {
		t.Fatal("defekte verschlüsselte config angenommen")
	}
	if _, err := LoadFile(filepath.Join(dir, "fehlt.json")); err == nil {
		t.Fatal("fehlende datei angenommen")
	}
}
