// Package relay ist der WebSocket-Tunnel (Protokoll: PROTOCOL.md).
package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/clientconfig"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/target"
)

// Subprotocol ist die Protokollkennung.
const Subprotocol = "smc-relay.v1"

const (
	maxControl   = 1024
	maxFrame     = 64 * 1024
	readChunk    = 32 * 1024
	controlWait  = 10 * time.Second
	writeTimeout = 30 * time.Second
)

// Options steuern Grenzen und Ziele.
type Options struct {
	Tokens      *auth.Store
	Policy      *target.Policy
	MaxPerToken int
	MaxTotal    int
	IdleTimeout time.Duration
	MaxDuration time.Duration
	// AuthFailPerMinute: fehlgeschlagene Anmeldungen je Absender-IP und
	// Minute, danach 429 bis zum Ende der Minute (auch mit gültigem
	// Token). 0 schaltet die Grenze ab.
	AuthFailPerMinute int
	// Configs: Token-Name → Datei für GET /v1/config (smc-config.v1).
	Configs map[string]string
	// Wipe: Token-Name → Umfang des Remote-Wipe („managed“/„all“). Für
	// diese Tokens liefert /v1/config die Wipe-Anweisung; Tunnel: 403.
	Wipe map[string]string
	// WipeFiles: Token-Name → versiegelte Wipe-Anweisung (Issue #29); wird
	// statt der Klartext-Anweisung ausgeliefert.
	WipeFiles map[string]string
	Log       *slog.Logger
	// Now ersetzt die Uhr (Tests).
	Now func() time.Time
}

// maxFailEntries begrenzt den Speicher der Fehlversuche; abgelaufene
// Einträge werden dann entfernt.
const maxFailEntries = 10000

type failWindow struct {
	start time.Time
	count int
}

// Server bedient /v1/tunnel, /v1/config und /healthz.
type Server struct {
	o     Options
	mu    sync.Mutex
	per   map[string]int
	total int
	fails map[string]*failWindow
}

// New erzeugt den Server.
func New(o Options) *Server {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Server{o: o, per: map[string]int{}, fails: map[string]*failWindow{}}
}

// Handler liefert den HTTP-Handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /v1/tunnel", s.tunnel)
	mux.HandleFunc("GET /v1/config", s.config)
	return mux
}

// config liefert die Client-Konfiguration zum Token (PROTOCOL.md,
// „Konfiguration“). Die Datei wird je Abruf gelesen und geprüft; ihr Inhalt
// erscheint nie im Log.
func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	if s.blocked(ip) {
		s.o.Log.Warn("config abgelehnt", "grund", "anmeldeversuche", "remote", ip)
		http.Error(w, "too many failed attempts", http.StatusTooManyRequests)
		return
	}
	name, ok := s.o.Tokens.Check(auth.FromRequest(r))
	if !ok {
		s.failed(ip)
		s.o.Log.Warn("config abgelehnt", "grund", "token", "remote", ip)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if scope, ok := s.o.Wipe[name]; ok {
		if path, sealed := s.o.WipeFiles[name]; sealed {
			// Versiegelt (Issue #29): unverändert ausliefern; der Relay
			// kennt Inhalt und Kennung nicht.
			f, err := clientconfig.LoadFile(path)
			if err != nil || !f.Encrypted() {
				s.o.Log.Error("fernlöschen defekt", "client", name, "fehler", "versiegelte Anweisung nicht lesbar")
				http.Error(w, "config unavailable", http.StatusInternalServerError)
				return
			}
			body, err := json.Marshal(f.Sealed)
			if err != nil {
				http.Error(w, "config unavailable", http.StatusInternalServerError)
				return
			}
			writeJSON(w, body)
			s.o.Log.Warn("fernlöschen ausgeliefert", "client", name, "remote", ip, "umfang", scope, "verschluesselt", true)
			return
		}
		wipe, err := clientconfig.NewWipe(scope)
		if err != nil {
			s.o.Log.Error("fernlöschen defekt", "client", name, "fehler", err.Error())
			http.Error(w, "config unavailable", http.StatusInternalServerError)
			return
		}
		body, _ := json.Marshal(wipe)
		writeJSON(w, body)
		s.o.Log.Warn("fernlöschen ausgeliefert", "client", name, "remote", ip, "umfang", scope, "verschluesselt", false)
		return
	}
	path, ok := s.o.Configs[name]
	if !ok {
		s.o.Log.Info("config abgefragt", "client", name, "ergebnis", "keine")
		http.Error(w, "no config for this client", http.StatusNotFound)
		return
	}
	f, err := clientconfig.LoadFile(path)
	if err != nil {
		// Fehlertext nennt nur Feld und Position, keine Werte.
		s.o.Log.Error("config defekt", "client", name, "fehler", err.Error())
		http.Error(w, "config unavailable", http.StatusInternalServerError)
		return
	}
	if f.Encrypted() {
		// smc-config.v3: unverändert ausliefern; der Relay kennt den
		// Inhalt nicht (Issue #24).
		body, err := json.Marshal(f.Sealed)
		if err != nil {
			http.Error(w, "config unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, body)
		s.o.Log.Info("config ausgeliefert", "client", name, "remote", ip, "verschluesselt", true)
		return
	}
	c := f.Plain
	body, err := json.Marshal(c)
	if err != nil {
		http.Error(w, "config unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(w, body)
	s.o.Log.Info("config ausgeliefert", "client", name, "remote", ip, "verschluesselt", false,
		"konten", len(c.Accounts), "dav", len(c.Dav))
}

// writeJSON schreibt eine JSON-Antwort ohne Zwischenspeicher.
func writeJSON(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

func (s *Server) acquire(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= s.o.MaxTotal || s.per[name] >= s.o.MaxPerToken {
		return false
	}
	s.total++
	s.per[name]++
	return true
}

func (s *Server) release(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	s.per[name]--
	if s.per[name] == 0 {
		delete(s.per, name)
	}
}

// blocked meldet, ob die IP ihre Fehlversuche dieser Minute aufgebraucht hat.
func (s *Server) blocked(ip string) bool {
	if s.o.AuthFailPerMinute <= 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fails[ip]
	if f == nil {
		return false
	}
	if s.o.Now().Sub(f.start) >= time.Minute {
		delete(s.fails, ip)
		return false
	}
	return f.count >= s.o.AuthFailPerMinute
}

// failed zählt einen Fehlversuch der IP.
func (s *Server) failed(ip string) {
	if s.o.AuthFailPerMinute <= 0 {
		return
	}
	now := s.o.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.fails) >= maxFailEntries {
		for k, f := range s.fails {
			if now.Sub(f.start) >= time.Minute {
				delete(s.fails, k)
			}
		}
	}
	f := s.fails[ip]
	if f == nil || now.Sub(f.start) >= time.Minute {
		if f == nil && len(s.fails) >= maxFailEntries {
			// Voll mit frischen Einträgen: diese IP nicht mehr erfassen.
			return
		}
		s.fails[ip] = &failWindow{start: now, count: 1}
		return
	}
	f.count++
}

// counts liefert die Zahl offener Tunnel dieses Tokens und insgesamt.
func (s *Server) counts(name string) (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.per[name], s.total
}

// Active liefert die Zahl offener Tunnel (für Tests).
func (s *Server) Active() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total
}

func wantsSubprotocol(r *http.Request) bool {
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if strings.TrimSpace(p) == Subprotocol {
				return true
			}
		}
	}
	return false
}

type control struct {
	V    int    `json:"v"`
	Op   string `json:"op"`
	Host string `json:"host"`
	Port int    `json:"port"`
}

type reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func connID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) tunnel(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	if s.blocked(ip) {
		s.o.Log.Warn("abgelehnt", "grund", "anmeldeversuche", "remote", ip)
		http.Error(w, "too many failed attempts", http.StatusTooManyRequests)
		return
	}
	name, ok := s.o.Tokens.Check(auth.FromRequest(r))
	if !ok {
		s.failed(ip)
		s.o.Log.Warn("abgelehnt", "grund", "token", "remote", ip)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if _, wiped := s.o.Wipe[name]; wiped {
		s.o.Log.Warn("abgelehnt", "grund", "fernlöschen", "client", name, "remote", ip)
		http.Error(w, "client revoked", http.StatusForbidden)
		return
	}
	if !wantsSubprotocol(r) {
		http.Error(w, "subprotocol "+Subprotocol+" required", http.StatusBadRequest)
		return
	}
	if !s.acquire(name) {
		s.o.Log.Warn("abgelehnt", "grund", "limit", "client", name)
		http.Error(w, "too many tunnels", http.StatusTooManyRequests)
		return
	}
	defer s.release(name)

	var lastActivity atomic.Int64
	touch := func() { lastActivity.Store(time.Now().UnixNano()) }
	touch()
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols: []string{Subprotocol},
		OnPingReceived: func(context.Context, []byte) bool {
			touch()
			return true
		},
	})
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	c.SetReadLimit(maxFrame)

	id := connID()
	ctx, cancel := context.WithTimeout(r.Context(), s.o.MaxDuration)
	defer cancel()

	// Steuerframe.
	cctx, ccancel := context.WithTimeout(ctx, controlWait)
	typ, msg, err := c.Read(cctx)
	ccancel()
	if err != nil {
		return
	}
	var ctl control
	dec := json.NewDecoder(strings.NewReader(string(msg)))
	dec.DisallowUnknownFields()
	if typ != websocket.MessageText || len(msg) > maxControl || dec.Decode(&ctl) != nil || ctl.V != 1 {
		s.fail(ctx, c, target.ErrBad)
		return
	}
	switch ctl.Op {
	case "probe":
		_ = s.send(ctx, c, reply{OK: true})
		_ = c.Close(websocket.StatusNormalClosure, "")
		return
	case "connect":
	default:
		s.fail(ctx, c, target.ErrBad)
		return
	}

	start := time.Now()
	tcp, err := s.o.Policy.Dial(ctx, ctl.Host, ctl.Port)
	if err != nil {
		s.o.Log.Info("ziel abgelehnt", "id", id, "client", name, "ziel", net.JoinHostPort(ctl.Host, strconv.Itoa(ctl.Port)), "grund", err.Error())
		s.fail(ctx, c, err)
		return
	}
	defer func() { _ = tcp.Close() }()
	// Offen-Zähler enthalten diesen Tunnel (Issue #18).
	per, total := s.counts(name)
	s.o.Log.Info("tunnel geöffnet",
		"id", id, "client", name, "ziel", net.JoinHostPort(ctl.Host, strconv.Itoa(ctl.Port)),
		"offen_client", per, "offen_gesamt", total)
	if err := s.send(ctx, c, reply{OK: true}); err != nil {
		return
	}

	var up, down atomic.Int64
	reason := s.pump(ctx, c, tcp, touch, &lastActivity, &up, &down)
	// Ohne den gerade beendeten Tunnel (Freigabe folgt per defer).
	per, total = s.counts(name)
	s.o.Log.Info("tunnel beendet",
		"id", id, "client", name, "ziel", net.JoinHostPort(ctl.Host, strconv.Itoa(ctl.Port)),
		"dauer", time.Since(start).Round(time.Millisecond).String(),
		"bytes_hin", up.Load(), "bytes_zurueck", down.Load(), "grund", reason,
		"offen_client", per-1, "offen_gesamt", total-1)
}

func (s *Server) pump(ctx context.Context, c *websocket.Conn, tcp net.Conn, touch func(), last *atomic.Int64, up, down *atomic.Int64) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan string, 3)

	// Client → Ziel.
	go func() {
		for {
			typ, rd, err := c.Reader(ctx)
			if err != nil {
				done <- "client_geschlossen"
				return
			}
			touch()
			if typ != websocket.MessageBinary {
				_ = c.Close(websocket.StatusUnsupportedData, "binary only")
				done <- "textframe"
				return
			}
			n, err := io.Copy(tcp, rd)
			up.Add(n)
			if err != nil {
				done <- "ziel_schreibfehler"
				return
			}
		}
	}()

	// Ziel → Client.
	go func() {
		buf := make([]byte, readChunk)
		for {
			n, err := tcp.Read(buf)
			if n > 0 {
				touch()
				wctx, wcancel := context.WithTimeout(ctx, writeTimeout)
				werr := c.Write(wctx, websocket.MessageBinary, buf[:n])
				wcancel()
				if werr != nil {
					done <- "client_schreibfehler"
					return
				}
				down.Add(int64(n))
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					_ = c.Close(websocket.StatusNormalClosure, "")
					done <- "ziel_geschlossen"
				} else {
					done <- "ziel_lesefehler"
				}
				return
			}
		}
	}()

	// Leerlauf und Höchstdauer.
	go func() {
		t := time.NewTicker(s.o.IdleTimeout / 4)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				done <- "hoechstdauer"
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) > s.o.IdleTimeout {
					_ = c.Close(websocket.StatusPolicyViolation, "idle")
					done <- "leerlauf"
					return
				}
			}
		}
	}()

	reason := <-done
	_ = tcp.Close()
	return reason
}

func (s *Server) send(ctx context.Context, c *websocket.Conn, r reply) error {
	b, _ := json.Marshal(r)
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return c.Write(wctx, websocket.MessageText, b)
}

func (s *Server) fail(ctx context.Context, c *websocket.Conn, err error) {
	code := "dial_failed"
	status := websocket.StatusInternalError
	switch {
	case errors.Is(err, target.ErrBad):
		code, status = "bad_request", websocket.StatusPolicyViolation
	case errors.Is(err, target.ErrForbidden):
		code, status = "forbidden_target", websocket.StatusPolicyViolation
	}
	_ = s.send(ctx, c, reply{OK: false, Error: code})
	_ = c.Close(status, code)
}

func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return h
}
