package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/target"
)

type env struct {
	t      *testing.T
	srv    *httptest.Server
	relay  *Server
	token  string
	echo   net.Listener
	port   int
	logbuf *syncBuf
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Echo-Ziel: schickt alles zurück; "BYE" schließt die Verbindung.
func echoServer(t *testing.T) net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if bytes.Equal(buf[:n], []byte("BYE")) {
							return
						}
						_, _ = c.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return l
}

func newEnv(t *testing.T, mod func(*Options)) *env {
	t.Helper()
	tok, _ := auth.NewToken()
	store, _ := auth.NewStore([]auth.Entry{{Name: "laptop", SHA256: auth.Hash(tok)}})
	echo := echoServer(t)
	port := echo.Addr().(*net.TCPAddr).Port
	lb := &syncBuf{}
	o := Options{
		Tokens: store,
		Policy: &target.Policy{
			AllowedPorts: []int{port},
			AllowPrivate: true,
			DialTimeout:  2 * time.Second,
		},
		MaxPerToken: 5,
		MaxTotal:    10,
		IdleTimeout: 5 * time.Second,
		MaxDuration: time.Minute,
		Log:         slog.New(slog.NewTextHandler(lb, nil)),
	}
	if mod != nil {
		mod(&o)
	}
	r := New(o)
	srv := httptest.NewTLSServer(r.Handler())
	t.Cleanup(func() {
		srv.Close()
		_ = echo.Close()
	})
	return &env{t: t, srv: srv, relay: r, token: tok, echo: echo, port: port, logbuf: lb}
}

func (e *env) dial(token string, subprotocol bool) (*websocket.Conn, *http.Response, error) {
	h := http.Header{}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	o := &websocket.DialOptions{HTTPClient: e.srv.Client(), HTTPHeader: h}
	if subprotocol {
		o.Subprotocols = []string{Subprotocol}
	}
	url := "wss" + strings.TrimPrefix(e.srv.URL, "https") + "/v1/tunnel"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return websocket.Dial(ctx, url, o)
}

func ctl(t *testing.T, c *websocket.Conn, v any) reply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, _ := json.Marshal(v)
	if err := c.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
	typ, msg, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if typ != websocket.MessageText {
		t.Fatal("Antwort ist kein Textframe")
	}
	var r reply
	if err := json.Unmarshal(msg, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func (e *env) connect() *websocket.Conn {
	c, _, err := e.dial(e.token, true)
	if err != nil {
		e.t.Fatal(err)
	}
	if r := ctl(e.t, c, map[string]any{"v": 1, "op": "connect", "host": "127.0.0.1", "port": e.port}); !r.OK {
		e.t.Fatalf("connect: %+v", r)
	}
	return c
}

func TestProbe(t *testing.T) {
	e := newEnv(t, nil)
	c, resp, err := e.dial(e.token, true)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("Sec-WebSocket-Protocol") != Subprotocol {
		t.Fatal("Subprotokoll nicht bestätigt")
	}
	if r := ctl(t, c, map[string]any{"v": 1, "op": "probe"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	_, _, err = c.Read(context.Background())
	if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Fatalf("nach probe schließen: %v", err)
	}
}

func TestAuthUndSubprotokoll(t *testing.T) {
	e := newEnv(t, nil)
	for _, tok := range []string{"", "falsch", e.token + "x"} {
		_, resp, err := e.dial(tok, true)
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("Token %q: %v %v", tok, err, resp)
		}
	}
	_, resp, err := e.dial(e.token, false)
	if err == nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("ohne Subprotokoll: %v", err)
	}
	if strings.Contains(e.logbuf.String(), e.token) {
		t.Fatal("Token im Protokoll")
	}
}

func TestTunnelEinsZuEins(t *testing.T) {
	e := newEnv(t, nil)
	c := e.connect()
	defer func() { _ = c.CloseNow() }()
	nc := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
	data := make([]byte, 300*1024)
	_, _ = rand.Read(data)
	data = append([]byte("GEHEIM-PAYLOAD "), data...)
	go func() {
		for off := 0; off < len(data); off += 16 * 1024 {
			end := min(off+16*1024, len(data))
			_, _ = nc.Write(data[off:end])
		}
	}()
	got := make([]byte, len(data))
	_ = nc.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(nc, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("Daten verändert")
	}
	// Ziel schließt → Tunnel endet normal.
	_, _ = nc.Write([]byte("BYE"))
	_, err := nc.Read(make([]byte, 1))
	if !errors.Is(err, io.EOF) {
		t.Fatalf("erwartet EOF: %v", err)
	}
	waitFor(t, func() bool { return e.relay.Active() == 0 })
	log := e.logbuf.String()
	if strings.Contains(log, "GEHEIM") || strings.Contains(log, e.token) {
		t.Fatal("Nutzdaten oder Token im Protokoll")
	}
	if !strings.Contains(log, "tunnel beendet") || !strings.Contains(log, "client=laptop") {
		t.Fatalf("Protokoll unvollständig: %s", log)
	}
	// Issue #18: Öffnen wird protokolliert, gleiche id wie beim Ende,
	// mit Zahl offener Tunnel (beim Öffnen 1, nach dem Ende 0).
	var open, closed string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, `msg="tunnel geöffnet"`) {
			open = l
		}
		if strings.Contains(l, `msg="tunnel beendet"`) {
			closed = l
		}
	}
	if open == "" || closed == "" {
		t.Fatalf("geöffnet/beendet fehlt: %s", log)
	}
	id := func(l string) string {
		for _, f := range strings.Fields(l) {
			if strings.HasPrefix(f, "id=") {
				return f
			}
		}
		return ""
	}
	if id(open) == "" || id(open) != id(closed) {
		t.Fatalf("id passt nicht: %q / %q", open, closed)
	}
	for _, want := range []string{"client=laptop", "offen_client=1", "offen_gesamt=1", "ziel="} {
		if !strings.Contains(open, want) {
			t.Fatalf("%s fehlt in: %s", want, open)
		}
	}
	if !strings.Contains(closed, "offen_client=0") || !strings.Contains(closed, "offen_gesamt=0") {
		t.Fatalf("Zähler nach dem Ende: %s", closed)
	}
}

func TestSteuerframeUndZiel(t *testing.T) {
	e := newEnv(t, nil)
	cases := []struct {
		msg  any
		want string
	}{
		{map[string]any{"v": 1, "op": "connect", "host": "127.0.0.1", "port": 22}, "forbidden_target"},
		{map[string]any{"v": 1, "op": "connect", "host": "a b", "port": e.port}, "bad_request"},
		{map[string]any{"v": 2, "op": "probe"}, "bad_request"},
		{map[string]any{"v": 1, "op": "shell"}, "bad_request"},
		{map[string]any{"v": 1, "op": "probe", "extra": true}, "bad_request"},
		{map[string]any{"v": 1, "op": "connect", "host": strings.Repeat("a", 2000), "port": e.port}, "bad_request"},
	}
	for _, c := range cases {
		ws, _, err := e.dial(e.token, true)
		if err != nil {
			t.Fatal(err)
		}
		r := ctl(t, ws, c.msg)
		if r.OK || r.Error != c.want {
			t.Errorf("%v: %+v", c.msg, r)
		}
		_ = ws.CloseNow()
	}
	// Binärframe statt Steuerframe.
	ws, _, _ := e.dial(e.token, true)
	_ = ws.Write(context.Background(), websocket.MessageBinary, []byte("{}"))
	_, msg, _ := ws.Read(context.Background())
	if !strings.Contains(string(msg), "bad_request") {
		t.Fatalf("binär: %s", msg)
	}
	_ = ws.CloseNow()
	waitFor(t, func() bool { return e.relay.Active() == 0 })
}

func TestTextframeImTunnelBeendet(t *testing.T) {
	e := newEnv(t, nil)
	c := e.connect()
	_ = c.Write(context.Background(), websocket.MessageText, []byte("x"))
	_, _, err := c.Read(context.Background())
	if websocket.CloseStatus(err) != websocket.StatusUnsupportedData {
		t.Fatalf("%v", err)
	}
}

func TestLimitJeToken(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.MaxPerToken = 1 })
	c := e.connect()
	defer func() { _ = c.CloseNow() }()
	_, resp, err := e.dial(e.token, true)
	if err == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("zweiter Tunnel: %v", err)
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
	waitFor(t, func() bool { return e.relay.Active() == 0 })
	c2 := e.connect()
	_ = c2.CloseNow()
}

func TestGesamtlimit(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.MaxPerToken = 5; o.MaxTotal = 2 })
	c1 := e.connect()
	defer func() { _ = c1.CloseNow() }()
	c2 := e.connect()
	defer func() { _ = c2.CloseNow() }()
	_, resp, err := e.dial(e.token, true)
	if err == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("dritter Tunnel über Gesamtlimit: %v", err)
	}
	if !strings.Contains(e.logbuf.String(), "grund=limit") {
		t.Fatal("Limit nicht protokolliert")
	}
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) add(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

func TestAnmeldeversucheJeIP(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
	e := newEnv(t, func(o *Options) { o.AuthFailPerMinute = 3; o.Now = clock.Now })
	wrong, _ := auth.NewToken()
	for i := range 3 {
		_, resp, err := e.dial(wrong, true)
		if err == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("Versuch %d: erwartet 401, %v", i+1, err)
		}
	}
	// Grenze erreicht: auch ein gültiges Token wird bis Minutenende abgewiesen,
	// ohne dass das Token geprüft wird.
	for _, tok := range []string{wrong, e.token} {
		_, resp, err := e.dial(tok, true)
		if err == nil || resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("erwartet 429, %v", err)
		}
	}
	if !strings.Contains(e.logbuf.String(), "grund=anmeldeversuche") {
		t.Fatal("Sperre nicht protokolliert")
	}
	clock.add(61 * time.Second)
	c := e.connect()
	_ = c.CloseNow()
}

func TestAnmeldeversucheAbschaltbar(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.AuthFailPerMinute = 0 })
	wrong, _ := auth.NewToken()
	for i := range 10 {
		_, resp, err := e.dial(wrong, true)
		if err == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("Versuch %d: erwartet 401, %v", i+1, err)
		}
	}
	c := e.connect()
	_ = c.CloseNow()
}

func TestFehlversucheSpeicherBegrenzt(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
	s := New(Options{AuthFailPerMinute: 1, Now: clock.Now})
	for i := range maxFailEntries + 50 {
		s.failed("ip-" + strconv.Itoa(i))
	}
	if len(s.fails) > maxFailEntries {
		t.Fatalf("zu viele Einträge: %d", len(s.fails))
	}
	clock.add(2 * time.Minute)
	s.failed("neu")
	if len(s.fails) != 1 || !s.blocked("neu") {
		t.Fatalf("abgelaufene Einträge nicht entfernt: %d", len(s.fails))
	}
}

func TestLeerlauf(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.IdleTimeout = 400 * time.Millisecond })
	// Mit Ping bleibt der Tunnel offen.
	c := e.connect()
	go func() {
		// Leser nötig, damit Pongs verarbeitet werden.
		for {
			if _, _, err := c.Read(context.Background()); err != nil {
				return
			}
		}
	}()
	for range 6 {
		time.Sleep(150 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if err := c.Ping(ctx); err != nil {
			cancel()
			t.Fatalf("mit Ping geschlossen: %v", err)
		}
		cancel()
	}
	_ = c.CloseNow()
	// Ohne Ping wird geschlossen.
	c2 := e.connect()
	start := time.Now()
	_, _, err := c2.Read(context.Background())
	if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("erwartet Leerlauf-Ende: %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("zu spät")
	}
}

func TestGesundheit(t *testing.T) {
	e := newEnv(t, nil)
	resp, err := e.srv.Client().Get(e.srv.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", err, resp)
	}
	_ = resp.Body.Close()
	resp, _ = e.srv.Client().Get(e.srv.URL + "/v1/tunnel?x=" + strconv.Itoa(1))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("ohne Token")
	}
	_ = resp.Body.Close()
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("Zeitüberschreitung")
}

// ---------------------------------------------------------- GET /v1/config

func clientConfig(t *testing.T, name, secret string) string {
	t.Helper()
	data := `{"version":1,"accounts":[{"id":"` + name + `-mail","name":"` + name + `","email":"` + name + `@example.org","username":"` + name + `","password":"` + secret + `",
 "imap":{"host":"imap.example.org","port":993,"security":"tls"},"smtp":{"host":"smtp.example.org","port":465,"security":"tls"}}],"dav":[]}`
	p := t.TempDir() + "/" + name + ".json"
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *env) getConfig(token string) (*http.Response, []byte) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/v1/config", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp, body
}

func TestConfigJeToken(t *testing.T) {
	tokA, _ := auth.NewToken()
	tokB, _ := auth.NewToken()
	tokC, _ := auth.NewToken()
	geheimA, _ := auth.NewToken()
	geheimB, _ := auth.NewToken()
	e := newEnv(t, func(o *Options) {
		o.Tokens, _ = auth.NewStore([]auth.Entry{
			{Name: "alice", SHA256: auth.Hash(tokA)},
			{Name: "bob", SHA256: auth.Hash(tokB)},
			{Name: "carol", SHA256: auth.Hash(tokC)},
		})
		o.Configs = map[string]string{
			"alice": clientConfig(t, "alice", geheimA),
			"bob":   clientConfig(t, "bob", geheimB),
		}
	})
	// Jeder Token bekommt nur seine Config.
	for _, c := range []struct{ tok, name, geheim, fremd string }{
		{tokA, "alice", geheimA, geheimB},
		{tokB, "bob", geheimB, geheimA},
	} {
		resp, body := e.getConfig(c.tok)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", c.name, resp.StatusCode)
		}
		if resp.Header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") || resp.ContentLength != int64(len(body)) {
			t.Fatalf("%s: Kopfzeilen %v", c.name, resp.Header)
		}
		var got struct {
			Version  int `json:"version"`
			Accounts []struct {
				Email    string `json:"email"`
				Password string `json:"password"`
			} `json:"accounts"`
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		if got.Version != 1 || got.Accounts[0].Email != c.name+"@example.org" || got.Accounts[0].Password != c.geheim {
			t.Fatalf("%s: falsche Config", c.name)
		}
		if strings.Contains(string(body), c.fremd) {
			t.Fatalf("%s: fremde Zugangsdaten", c.name)
		}
	}
	// Token ohne Config: 404.
	if resp, _ := e.getConfig(tokC); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("ohne Config: %d", resp.StatusCode)
	}
	// Nie Inhalte oder Tokens im Log.
	log := e.logbuf.String()
	for _, s := range []string{geheimA, geheimB, tokA, tokB, tokC, "imap.example.org"} {
		if strings.Contains(log, s) {
			t.Fatal("Log enthält Config-Inhalt oder Token")
		}
	}
	if !strings.Contains(log, "config ausgeliefert") || !strings.Contains(log, "client=alice") {
		t.Fatal("Abruf nicht protokolliert")
	}
}

func TestConfigOhneGueltigesToken(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.Configs = map[string]string{"laptop": clientConfig(t, "laptop", "geheim-laptop")}
	})
	falsch, _ := auth.NewToken()
	for _, tok := range []string{"", falsch, strings.Repeat("x", 600)} {
		resp, body := e.getConfig(tok)
		if resp.StatusCode != http.StatusUnauthorized || strings.Contains(string(body), "geheim") {
			t.Fatalf("erwartet 401 ohne Inhalt, %d", resp.StatusCode)
		}
	}
	// Nur GET.
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/config", nil)
	req.Header.Set("Authorization", "Bearer "+e.token)
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", resp.StatusCode)
	}
}

func TestConfigSperreNachFehlversuchen(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
	e := newEnv(t, func(o *Options) {
		o.AuthFailPerMinute = 2
		o.Now = clock.Now
		o.Configs = map[string]string{"laptop": clientConfig(t, "laptop", "geheim-laptop")}
	})
	falsch, _ := auth.NewToken()
	for range 2 {
		if resp, _ := e.getConfig(falsch); resp.StatusCode != http.StatusUnauthorized {
			t.Fatal("erwartet 401")
		}
	}
	if resp, _ := e.getConfig(e.token); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("erwartet 429, %d", resp.StatusCode)
	}
	clock.add(61 * time.Second)
	if resp, _ := e.getConfig(e.token); resp.StatusCode != http.StatusOK {
		t.Fatalf("nach Ablauf: %d", resp.StatusCode)
	}
}

func TestConfigDefekteDatei(t *testing.T) {
	p := t.TempDir() + "/kaputt.json"
	if err := os.WriteFile(p, []byte(`{"version":1,"accounts":[{"id":"x","password":"geheim-kaputt"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) { o.Configs = map[string]string{"laptop": p} })
	resp, body := e.getConfig(e.token)
	if resp.StatusCode != http.StatusInternalServerError || strings.Contains(string(body), "geheim") {
		t.Fatalf("erwartet 500 ohne Inhalt, %d", resp.StatusCode)
	}
	if strings.Contains(e.logbuf.String(), "geheim-kaputt") {
		t.Fatal("Log enthält Passwort")
	}
}
