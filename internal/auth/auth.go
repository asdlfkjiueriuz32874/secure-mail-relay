// Package auth prüft Bearer-Tokens gegen gespeicherte SHA-256-Hashes.
//
// Tokens werden nie gespeichert oder protokolliert, nur ihr Hash. Der
// Vergleich läuft in konstanter Zeit über alle bekannten Hashes, damit die
// Antwortzeit nichts über Treffer verrät.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
)

// TokenBytes ist die Länge neuer Tokens in Byte (256 Bit).
const TokenBytes = 32

// Entry ist ein bekannter Client: Name (nur für Protokoll und Limits) und
// SHA-256 des Tokens (hex, 64 Zeichen).
type Entry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// Store hält die geprüften Hashes.
type Store struct {
	names  []string
	hashes [][]byte
}

// NewStore prüft die Einträge (Name gesetzt, Hash 64 Hex-Zeichen, keine
// Doppelten).
func NewStore(entries []Entry) (*Store, error) {
	s := &Store{}
	seen := map[string]bool{}
	for _, e := range entries {
		if strings.TrimSpace(e.Name) == "" {
			return nil, errors.New("token ohne Namen")
		}
		h, err := hex.DecodeString(e.SHA256)
		if err != nil || len(h) != sha256.Size {
			return nil, errors.New("token " + e.Name + ": sha256 muss 64 Hex-Zeichen haben")
		}
		if seen[e.Name] || seen[string(h)] {
			return nil, errors.New("token " + e.Name + " doppelt")
		}
		seen[e.Name], seen[string(h)] = true, true
		s.names = append(s.names, e.Name)
		s.hashes = append(s.hashes, h)
	}
	if len(s.hashes) == 0 {
		return nil, errors.New("keine Tokens konfiguriert")
	}
	return s, nil
}

// Hash liefert den SHA-256 eines Tokens als Hex.
func Hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// NewToken erzeugt ein zufälliges Token (Base64url ohne Padding).
func NewToken() (string, error) {
	b := make([]byte, TokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Check liefert den Namen zum Token oder "", false. Alle Hashes werden
// verglichen, unabhängig vom Treffer.
func (s *Store) Check(token string) (string, bool) {
	if token == "" || len(token) > 512 {
		return "", false
	}
	h := sha256.Sum256([]byte(token))
	found := -1
	for i, k := range s.hashes {
		if subtle.ConstantTimeCompare(h[:], k) == 1 {
			found = i
		}
	}
	if found < 0 {
		return "", false
	}
	return s.names[found], true
}

// FromRequest liest `Authorization: Bearer <token>`.
func FromRequest(r *http.Request) string {
	v := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(v) <= len(p) || !strings.EqualFold(v[:len(p)], p) {
		return ""
	}
	return strings.TrimSpace(v[len(p):])
}
