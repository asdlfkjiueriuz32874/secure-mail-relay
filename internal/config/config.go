// Package config lädt die Relay-Konfiguration (JSON) und prüft sie.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/clientconfig"
)

// Duration erlaubt Angaben wie "120s" oder "24h" in JSON.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("ungültige Dauer: als Zeichenkette angeben, z. B. \"120s\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil || v <= 0 {
		return fmt.Errorf("ungültige Dauer %q", s)
	}
	*d = Duration(v)
	return nil
}

// Config ist die Datei-Konfiguration.
type Config struct {
	// Adresse, z. B. ":443" oder "127.0.0.1:8443".
	Listen string `json:"listen"`
	// Zertifikat und Schlüssel (PEM). Ohne beide nur Klartext-HTTP auf
	// Loopback (für einen vorgeschalteten Reverse-Proxy mit TLS).
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`
	// Klartext-HTTP auch auf Nicht-Loopback erlauben (Issue #16,
	// Entscheidung des Inhabers): nur hinter einem TLS-Load-Balancer in
	// einem vertrauenswürdigen Netz, z. B. im Container mit ":8080".
	// Standard false: ohne TLS nur Loopback.
	AllowPlainHTTP bool `json:"allow_plain_http"`

	Tokens       []auth.Entry `json:"tokens"`
	AllowedPorts []int        `json:"allowed_ports"`
	AllowedHosts []string     `json:"allowed_hosts"`
	AllowPrivate bool         `json:"allow_private"`

	MaxPerToken int      `json:"max_per_token"`
	MaxTotal    int      `json:"max_total"`
	IdleTimeout Duration `json:"idle_timeout"`
	MaxDuration Duration `json:"max_duration"`
	DialTimeout Duration `json:"dial_timeout"`
	// Fehlgeschlagene Anmeldungen je IP und Minute (0 = aus). Hinter einem
	// Reverse-Proxy sehen alle Clients dieselbe IP; dann dort begrenzen
	// und hier 0 setzen.
	AuthFailPerMinute int `json:"auth_fail_per_minute"`
	// Client-Konfigurationen für GET /v1/config: Token-Name → Datei
	// (Schema smc-config.v1). Ohne Eintrag liefert der Relay 404.
	Configs map[string]string `json:"configs"`
	// Remote-Wipe (Issue #20): Token-Name → Umfang „managed“ oder „all“.
	// GET /v1/config liefert dann die Wipe-Anweisung (smc-config.v2), der
	// Tunnel ist für diesen Token gesperrt. Nicht zusammen mit „configs“.
	Wipe map[string]string `json:"wipe"`
	// Versiegelte Wipe-Anweisungen (Issue #29): Token-Name → Datei aus
	// „smc-relay seal -wipe“. Clients ab #184 führen nur diese aus; ohne
	// Eintrag liefert der Relay weiter die Klartext-Anweisung (ältere Clients).
	WipeFiles map[string]string `json:"wipe_files"`
}

// Standardwerte (siehe PROTOCOL.md).
func defaults() Config {
	return Config{
		Listen:       ":443",
		AllowedPorts: []int{993, 143, 465, 587, 443},
		MaxPerToken:  20,
		MaxTotal:     500,
		IdleTimeout:  Duration(120 * time.Second),
		MaxDuration:  Duration(24 * time.Hour),
		DialTimeout:  Duration(10 * time.Second),

		AuthFailPerMinute: 30,
	}
}

// Load liest und prüft die Datei. Unbekannte Felder sind ein Fehler
// (Tippfehler in Sicherheitseinstellungen sollen auffallen).
func Load(path string) (*Config, error) {
	// Pfad kommt vom Betreiber (Startparameter), nie aus dem Netz.
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	c := defaults()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("ungültige Konfiguration: %w", err)
	}
	return &c, c.Validate()
}

// PlainOnNetwork: Klartext-HTTP auf einer Adresse, die nicht nur Loopback
// ist (für die Warnung beim Start).
func (c *Config) PlainOnNetwork() bool {
	if c.TLSCert != "" {
		return false
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return true
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}

// Validate prüft Werte und Kombinationen.
func (c *Config) Validate() error {
	if _, err := auth.NewStore(c.Tokens); err != nil {
		return err
	}
	if len(c.AllowedPorts) == 0 {
		return errors.New("allowed_ports ist leer")
	}
	for _, p := range c.AllowedPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("ungültiger Port %d", p)
		}
	}
	if c.MaxPerToken < 1 || c.MaxTotal < 1 || c.MaxPerToken > c.MaxTotal {
		return errors.New("max_per_token und max_total müssen ≥ 1 sein, max_per_token ≤ max_total")
	}
	if c.AuthFailPerMinute < 0 || c.AuthFailPerMinute > 10000 {
		return errors.New("auth_fail_per_minute zwischen 0 und 10000")
	}
	if time.Duration(c.IdleTimeout) < 45*time.Second {
		return errors.New("idle_timeout mindestens 45s (Client-Ping alle 30s)")
	}
	if err := c.validateConfigs(); err != nil {
		return err
	}
	if err := c.validateWipe(); err != nil {
		return err
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tls_cert und tls_key nur gemeinsam")
	}
	if c.TLSCert == "" && !c.AllowPlainHTTP {
		host, _, err := net.SplitHostPort(c.Listen)
		if err != nil {
			return fmt.Errorf("listen: %w", err)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return errors.New("ohne tls_cert/tls_key nur auf Loopback lauschen (z. B. 127.0.0.1:8080 hinter einem TLS-Reverse-Proxy) oder allow_plain_http setzen")
		}
	}
	if c.TLSCert != "" && c.AllowPlainHTTP {
		return errors.New("allow_plain_http nur ohne tls_cert/tls_key")
	}
	if c.TLSCert == "" {
		if _, _, err := net.SplitHostPort(c.Listen); err != nil {
			return fmt.Errorf("listen: %w", err)
		}
	}
	return nil
}

// validateWipe: jeder Name ist ein Token, Umfang bekannt, keine Config
// zugleich (gelöscht wird nur bei tatsächlich entfernter Config).
func (c *Config) validateWipe() error {
	names := map[string]bool{}
	for _, t := range c.Tokens {
		names[t.Name] = true
	}
	for name, scope := range c.Wipe {
		if !names[name] {
			return fmt.Errorf("wipe: kein Token mit Namen %q", name)
		}
		if !clientconfig.ValidWipeScope(scope) {
			return fmt.Errorf(`wipe %q: Umfang muss "managed" oder "all" sein`, name)
		}
		if _, ok := c.Configs[name]; ok {
			return fmt.Errorf("wipe %q: zugleich in configs; erst die Config entfernen", name)
		}
	}
	for name, path := range c.WipeFiles {
		if _, ok := c.Wipe[name]; !ok {
			return fmt.Errorf("wipe_files %q: kein Eintrag in wipe", name)
		}
		if path == "" {
			return fmt.Errorf("wipe_files: Pfad für %q fehlt", name)
		}
		f, err := clientconfig.LoadFile(path)
		if err != nil {
			return fmt.Errorf("wipe_files %q: %w", name, err)
		}
		if !f.Encrypted() {
			return fmt.Errorf("wipe_files %q: Datei ist nicht versiegelt (smc-relay seal -wipe)", name)
		}
	}
	return nil
}

// UnsealedWipes nennt Wipe-Tokens ohne versiegelte Anweisung (Warnung beim
// Start: Clients ab #184 führen sie nicht aus). Sortiert.
func (c *Config) UnsealedWipes() []string {
	var out []string
	for name := range c.Wipe {
		if _, ok := c.WipeFiles[name]; !ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// validateConfigs: jeder Name ist ein Token, jede Datei ist gültig.
func (c *Config) validateConfigs() error {
	names := map[string]bool{}
	for _, t := range c.Tokens {
		names[t.Name] = true
	}
	for name, path := range c.Configs {
		if !names[name] {
			return fmt.Errorf("configs: kein Token mit Namen %q", name)
		}
		if path == "" {
			return fmt.Errorf("configs: Pfad für %q fehlt", name)
		}
		if _, err := clientconfig.LoadFile(path); err != nil {
			return fmt.Errorf("configs %q: %w", name, err)
		}
	}
	return nil
}

// PlaintextConfigs nennt die Token-Namen, deren Config noch unverschlüsselt
// ist (übergangsweise erlaubt, Issue #24; Warnung beim Start). Sortiert.
func (c *Config) PlaintextConfigs() []string {
	var out []string
	for name, path := range c.Configs {
		if f, err := clientconfig.LoadFile(path); err == nil && !f.Encrypted() {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
