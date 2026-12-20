package clientconfig

// Verschlüsselte Client-Configs (Issue #24, Schema smc-config.v4).
//
// Der Relay speichert vom Token nur sha256(token). Die Config verschlüsselt
// der Betreiber beim Ausgeben des Tokens mit einem Schlüssel, der aus dem
// Token abgeleitet ist; der Relay liefert den Block unverändert aus und kann
// ihn selbst nicht entschlüsseln. Nur der Client mit dem Token kann es.
//
//	Schlüssel = HKDF-SHA256(IKM = 32 Byte Token, Salt = 32 Byte zufällig,
//	            Info = "smc-config.v4 key"), 32 Byte
//	Chiffre   = XChaCha20-Poly1305, Nonce 24 Byte zufällig,
//	            zusätzliche Daten = "smc-config.v4"
//	Klartext  = Config nach smc-config.v1
//
// Die Datei auf dem Relay ist genau die Antwort an den Client:
//
//	{"version":4,"encrypted":true,"alg":"hkdf-sha256+xchacha20poly1305",
//	 "salt":"…","nonce":"…","ciphertext":"…"}   (Base64url ohne Padding)

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// SealedVersion ist die Schema-Version verschlüsselter Configs.
const SealedVersion = 4

// SealedAlg nennt Schlüsselableitung und Chiffre.
const SealedAlg = "hkdf-sha256+xchacha20poly1305"

const (
	sealedInfo = "smc-config.v4 key"
	sealedAAD  = "smc-config.v4"
	saltLen    = 32
	tokenLen   = 32
)

// MaxSealedBytes begrenzt eine verschlüsselte Config (Base64 des Klartexts
// mit Tag, Salt, Nonce und Rahmen).
const MaxSealedBytes = MaxBytes*4/3 + 1024

// Sealed ist eine verschlüsselte Config (smc-config.v4).
type Sealed struct {
	Version    int    `json:"version"`
	Encrypted  bool   `json:"encrypted"`
	Alg        string `json:"alg"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

var b64 = base64.RawURLEncoding

// tokenKey leitet den Schlüssel aus dem Token ab. Das Token ist 32 Byte,
// Base64url ohne Padding (wie von „smc-relay token“ erzeugt).
func tokenKey(token string, salt []byte) ([]byte, error) {
	raw, err := b64.DecodeString(token)
	if err != nil || len(raw) != tokenLen {
		return nil, errors.New("token hat nicht das erwartete Format (32 Byte, Base64url)")
	}
	return hkdf.Key(sha256.New, raw, salt, sealedInfo, chacha20poly1305.KeySize)
}

// Seal prüft den Klartext (smc-config.v1) und verschlüsselt ihn für das
// Token. Salt und Nonce sind zufällig.
func Seal(token string, plain []byte) ([]byte, error) {
	salt := make([]byte, saltLen)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, errors.New("zufall nicht verfügbar")
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, errors.New("zufall nicht verfügbar")
	}
	return sealWith(token, plain, salt, nonce)
}

// sealWith ist Seal mit vorgegebenem Salt und Nonce (für Testvektoren).
func sealWith(token string, plain, salt, nonce []byte) ([]byte, error) {
	if _, err := Parse(plain); err != nil {
		return nil, err
	}
	return sealRaw(token, plain, salt, nonce)
}

// SealedWipe ist der Klartext einer versiegelten Wipe-Anweisung (Issue #29,
// Client #184): smc-config.v2 mit Einmal-Kennung und Ausstellungszeit.
type SealedWipe struct {
	Version int        `json:"version"`
	Wipe    WipeDetail `json:"wipe"`
	ID      string     `json:"id"`
	Issued  int64      `json:"issued"`
}

// SealWipe versiegelt eine Wipe-Anweisung für das Token. Die Kennung ist
// zufällig (128 Bit, Base64url); der Client führt jede Kennung höchstens
// einmal aus. Gibt die versiegelte Datei und die Kennung zurück.
func SealWipe(token, scope string, now time.Time) ([]byte, string, error) {
	if !ValidWipeScope(scope) {
		return nil, "", errors.New(`wipe muss "managed" oder "all" sein`)
	}
	raw := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, "", errors.New("zufall nicht verfügbar")
	}
	id := "w-" + b64.EncodeToString(raw)
	plain, err := json.Marshal(SealedWipe{
		Version: WipeVersion,
		Wipe:    WipeDetail{Scope: scope},
		ID:      id,
		Issued:  now.Unix(),
	})
	if err != nil {
		return nil, "", err
	}
	salt := make([]byte, saltLen)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, "", errors.New("zufall nicht verfügbar")
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, "", errors.New("zufall nicht verfügbar")
	}
	out, err := sealRaw(token, plain, salt, nonce)
	return out, id, err
}

// sealRaw verschlüsselt einen bereits geprüften Klartext.
func sealRaw(token string, plain, salt, nonce []byte) ([]byte, error) {
	key, err := tokenKey(token, salt)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, errors.New("schlüssel ungültig")
	}
	ct := aead.Seal(nil, nonce, plain, []byte(sealedAAD))
	return json.Marshal(Sealed{
		Version:    SealedVersion,
		Encrypted:  true,
		Alg:        SealedAlg,
		Salt:       b64.EncodeToString(salt),
		Nonce:      b64.EncodeToString(nonce),
		Ciphertext: b64.EncodeToString(ct),
	})
}

// ParseSealed liest und prüft den Rahmen einer verschlüsselten Config.
// Den Inhalt kann der Relay nicht prüfen (er kennt das Token nicht).
func ParseSealed(data []byte) (*Sealed, error) {
	if len(data) > MaxSealedBytes {
		return nil, errors.New("verschlüsselte config zu groß")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s Sealed
	if err := dec.Decode(&s); err != nil {
		return nil, errors.New("verschlüsselte config ist kein gültiges JSON nach smc-config.v4")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("verschlüsselte config enthält Daten nach dem JSON-Objekt")
	}
	if s.Version != SealedVersion || !s.Encrypted {
		return nil, errors.New(`verschlüsselte config: "version" muss 4 und "encrypted" true sein`)
	}
	if s.Alg != SealedAlg {
		return nil, errors.New("verschlüsselte config: unbekanntes Verfahren")
	}
	if salt, err := b64.DecodeString(s.Salt); err != nil || len(salt) != saltLen {
		return nil, errors.New("verschlüsselte config: salt ungültig")
	}
	if n, err := b64.DecodeString(s.Nonce); err != nil || len(n) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("verschlüsselte config: nonce ungültig")
	}
	ct, err := b64.DecodeString(s.Ciphertext)
	if err != nil || len(ct) <= chacha20poly1305.Overhead || len(ct) > MaxBytes+chacha20poly1305.Overhead {
		return nil, errors.New("verschlüsselte config: ciphertext ungültig")
	}
	return &s, nil
}

// Open entschlüsselt mit dem Token und prüft den Klartext (für das
// Werkzeug des Betreibers und Tests; der Relay selbst ruft es nie auf).
func Open(token string, data []byte) (*Config, error) {
	plain, err := openRaw(token, data)
	if err != nil {
		return nil, err
	}
	return Parse(plain)
}

// OpenWipe entschlüsselt eine versiegelte Wipe-Anweisung und prüft sie
// streng (wie der Client, Issue #29).
func OpenWipe(token string, data []byte) (*SealedWipe, error) {
	plain, err := openRaw(token, data)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	var w SealedWipe
	if err := dec.Decode(&w); err != nil {
		return nil, errors.New("wipe-anweisung ungültig")
	}
	if w.Version != WipeVersion || !ValidWipeScope(w.Wipe.Scope) || len(w.ID) < 16 || len(w.ID) > 64 || w.Issued <= 0 {
		return nil, errors.New("wipe-anweisung ungültig")
	}
	return &w, nil
}

// openRaw entschlüsselt den Rahmen und gibt den ungeprüften Klartext zurück.
func openRaw(token string, data []byte) ([]byte, error) {
	s, err := ParseSealed(data)
	if err != nil {
		return nil, err
	}
	salt, _ := b64.DecodeString(s.Salt)
	nonce, _ := b64.DecodeString(s.Nonce)
	ct, _ := b64.DecodeString(s.Ciphertext)
	key, err := tokenKey(token, salt)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, errors.New("schlüssel ungültig")
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(sealedAAD))
	if err != nil {
		return nil, errors.New("entschlüsseln fehlgeschlagen (falsches Token oder veränderte Daten)")
	}
	return plain, nil
}

// isSealed erkennt eine verschlüsselte Config am Feld "encrypted": true.
func isSealed(data []byte) bool {
	var probe struct {
		Encrypted *bool `json:"encrypted"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return false
	}
	return probe.Encrypted != nil && *probe.Encrypted
}

// File ist der Inhalt einer Config-Datei des Betreibers: entweder
// verschlüsselt (smc-config.v4) oder übergangsweise Klartext (smc-config.v1).
type File struct {
	Sealed *Sealed
	Plain  *Config
}

// Encrypted meldet, ob die Datei verschlüsselt ist.
func (f *File) Encrypted() bool { return f.Sealed != nil }

// LoadFile liest eine Config-Datei: verschlüsselt (am Attribut
// "encrypted": true erkannt) oder Klartext.
func LoadFile(path string) (*File, error) {
	data, err := readFile(path, MaxSealedBytes)
	if err != nil {
		return nil, err
	}
	if isSealed(data) {
		s, err := ParseSealed(data)
		if err != nil {
			return nil, err
		}
		return &File{Sealed: s}, nil
	}
	c, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return &File{Plain: c}, nil
}
