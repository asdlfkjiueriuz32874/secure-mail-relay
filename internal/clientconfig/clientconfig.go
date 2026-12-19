// Package clientconfig prüft die Client-Konfigurationen, die der Relay über
// GET /v1/config ausliefert (Schema smc-config.v1, siehe PROTOCOL.md).
//
// Die Dateien stammen vom Betreiber. Sie enthalten Zugangsdaten und werden
// deshalb nie protokolliert; Fehlermeldungen nennen nur Feld und Position.
package clientconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// Version ist die Schema-Version im Feld "version".
const Version = 1

// WipeVersion ist die Schema-Version der Wipe-Anweisung (smc-config.v2).
const WipeVersion = 2

// AliasVersion ist die Schema-Version einer Config mit Aliasen je Account
// (smc-config.v3, Issue #22): wie Version 1 plus optionales Feld
// "aliases". Version 1 bleibt gültig, darf aber keine Aliase enthalten,
// damit ältere Clients nie ein Feld erhalten, das sie ablehnen.
const AliasVersion = 3

// maxAliases ist die Höchstzahl der Aliase je Account.
const maxAliases = 20

// Umfänge des Remote-Wipe (PROTOCOL.md, „Remote-Wipe“).
const (
	WipeManaged = "managed"
	WipeAll     = "all"
)

// ValidWipeScope meldet, ob s ein bekannter Umfang ist.
func ValidWipeScope(s string) bool {
	return s == WipeManaged || s == WipeAll
}

// Wipe ist die Antwort von GET /v1/config für einen Token mit
// Wipe-Eintrag (smc-config.v2): Der Client löscht im angegebenen Umfang.
type Wipe struct {
	Version int        `json:"version"`
	Wipe    WipeDetail `json:"wipe"`
}

// WipeDetail nennt den Umfang.
type WipeDetail struct {
	Scope string `json:"scope"`
}

// NewWipe erzeugt die Anweisung; unbekannter Umfang ist ein Fehler.
func NewWipe(scope string) (*Wipe, error) {
	if !ValidWipeScope(scope) {
		return nil, errors.New(`wipe muss "managed" oder "all" sein`)
	}
	return &Wipe{Version: WipeVersion, Wipe: WipeDetail{Scope: scope}}, nil
}

// MaxBytes begrenzt eine Config-Datei.
const MaxBytes = 256 * 1024

const (
	maxEntries = 20
	maxField   = 254
	maxSecret  = 1024
)

// Server ist ein IMAP- oder SMTP-Server.
type Server struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"`
}

// Account ist ein Mailkonto.
type Account struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Username string `json:"username"`
	Password string `json:"password"`
	IMAP     Server `json:"imap"`
	SMTP     Server `json:"smtp"`
	// Aliases: weitere Absenderadressen dieses Kontos (nur Version 3).
	Aliases []Alias `json:"aliases,omitempty"`
}

// Alias ist eine weitere Absenderadresse eines Kontos.
type Alias struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

// Dav ist ein CalDAV-/CardDAV-Konto.
type Dav struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// Config ist eine Client-Konfiguration.
type Config struct {
	Version  int       `json:"version"`
	Accounts []Account `json:"accounts"`
	Dav      []Dav     `json:"dav"`
}

// Parse liest und prüft eine Config. Unbekannte Felder sind ein Fehler.
func Parse(data []byte) (*Config, error) {
	if len(data) > MaxBytes {
		return nil, errors.New("config zu groß")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, errors.New("config ist kein gültiges JSON nach smc-config.v1")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("config enthält Daten nach dem JSON-Objekt")
	}
	// Nicht angegebene Listen als leere Listen ausliefern, nie als null
	// (json.Marshal eines nil-Slices); ältere Clients lehnen null ab.
	if c.Accounts == nil {
		c.Accounts = []Account{}
	}
	if c.Dav == nil {
		c.Dav = []Dav{}
	}
	return &c, c.Validate()
}

// readFile liest eine Datei des Betreibers bis max Bytes (+1, damit
// Parse „zu groß“ erkennt). Der Pfad kommt aus der Relay-Konfiguration,
// nie aus dem Netz.
func readFile(path string, max int) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, errors.New("config-datei nicht lesbar")
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, errors.New("config-datei nicht lesbar")
	}
	return data, nil
}

// Load liest eine Klartext-Datei des Betreibers und prüft sie.
func Load(path string) (*Config, []byte, error) {
	data, err := readFile(path, MaxBytes)
	if err != nil {
		return nil, nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, nil, err
	}
	return c, data, nil
}

// Validate prüft alle Felder.
func (c *Config) Validate() error {
	if c.Version != Version && c.Version != AliasVersion {
		return fmt.Errorf("version muss %d oder %d sein", Version, AliasVersion)
	}
	if len(c.Accounts) == 0 && len(c.Dav) == 0 {
		return errors.New("weder accounts noch dav angegeben")
	}
	if len(c.Accounts) > maxEntries || len(c.Dav) > maxEntries {
		return fmt.Errorf("höchstens %d accounts und %d dav", maxEntries, maxEntries)
	}
	ids := map[string]bool{}
	for i, a := range c.Accounts {
		at := fmt.Sprintf("accounts[%d]", i)
		if err := checkID(a.ID, ids); err != nil {
			return fmt.Errorf("%s.id: %w", at, err)
		}
		if err := text(a.Name, 100); err != nil {
			return fmt.Errorf("%s.name: %w", at, err)
		}
		if err := email(a.Email); err != nil {
			return fmt.Errorf("%s.email: %w", at, err)
		}
		if err := text(a.Username, maxField); err != nil {
			return fmt.Errorf("%s.username: %w", at, err)
		}
		if err := secret(a.Password); err != nil {
			return fmt.Errorf("%s.password: %w", at, err)
		}
		if err := server(a.IMAP); err != nil {
			return fmt.Errorf("%s.imap: %w", at, err)
		}
		if err := server(a.SMTP); err != nil {
			return fmt.Errorf("%s.smtp: %w", at, err)
		}
		if err := aliases(c.Version, a); err != nil {
			return fmt.Errorf("%s.aliases: %w", at, err)
		}
	}
	for i, d := range c.Dav {
		at := fmt.Sprintf("dav[%d]", i)
		if err := checkID(d.ID, ids); err != nil {
			return fmt.Errorf("%s.id: %w", at, err)
		}
		if err := text(d.Name, 100); err != nil {
			return fmt.Errorf("%s.name: %w", at, err)
		}
		if err := httpsURL(d.URL); err != nil {
			return fmt.Errorf("%s.url: %w", at, err)
		}
		if err := text(d.Username, maxField); err != nil {
			return fmt.Errorf("%s.username: %w", at, err)
		}
		if err := secret(d.Password); err != nil {
			return fmt.Errorf("%s.password: %w", at, err)
		}
	}
	return nil
}

// aliases prüft die Aliase eines Accounts (nur in Version 3).
func aliases(version int, a Account) error {
	if a.Aliases == nil {
		return nil
	}
	if version != AliasVersion {
		return fmt.Errorf("nur ab version %d", AliasVersion)
	}
	if len(a.Aliases) > maxAliases {
		return fmt.Errorf("höchstens %d", maxAliases)
	}
	seen := map[string]bool{strings.ToLower(a.Email): true}
	for i, al := range a.Aliases {
		if err := email(al.Email); err != nil {
			return fmt.Errorf("[%d].email: %w", i, err)
		}
		if al.Name != "" {
			if err := text(al.Name, 100); err != nil {
				return fmt.Errorf("[%d].name: %w", i, err)
			}
		}
		k := strings.ToLower(al.Email)
		if seen[k] {
			return fmt.Errorf("[%d].email: doppelt oder gleich der Kontoadresse", i)
		}
		seen[k] = true
	}
	return nil
}

// checkID: 1–64 Zeichen a–z, 0–9, „-“; eindeutig über accounts und dav.
func checkID(id string, seen map[string]bool) error {
	if id == "" || len(id) > 64 {
		return errors.New("fehlt oder ist zu lang")
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return errors.New("nur a-z, 0-9 und -")
		}
	}
	if seen[id] {
		return errors.New("doppelt")
	}
	seen[id] = true
	return nil
}

func text(s string, max int) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("fehlt")
	}
	if len(s) > max {
		return errors.New("zu lang")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return errors.New("enthält Steuerzeichen")
		}
	}
	return nil
}

func secret(s string) error {
	if s == "" {
		return errors.New("fehlt")
	}
	if len(s) > maxSecret {
		return errors.New("zu lang")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return errors.New("enthält Steuerzeichen")
		}
	}
	return nil
}

func email(s string) error {
	if err := text(s, maxField); err != nil {
		return err
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || strings.ContainsAny(s, " <>\"") || strings.Contains(domain, "@") {
		return errors.New("ungültige Adresse")
	}
	return nil
}

func hostname(h string) error {
	if h == "" || len(h) > 253 {
		return errors.New("host fehlt oder ist zu lang")
	}
	if net.ParseIP(h) != nil {
		return nil
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return errors.New("ungültiger host")
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return errors.New("ungültiger host")
			}
		}
	}
	return nil
}

func server(s Server) error {
	if err := hostname(s.Host); err != nil {
		return err
	}
	if s.Port < 1 || s.Port > 65535 {
		return errors.New("ungültiger port")
	}
	if s.Security != "tls" && s.Security != "starttls" {
		return errors.New(`security muss "tls" oder "starttls" sein`)
	}
	return nil
}

func httpsURL(s string) error {
	if len(s) > 2000 {
		return errors.New("zu lang")
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return errors.New("nur https:// ohne Zugangsdaten in der Adresse")
	}
	return hostname(u.Hostname())
}
