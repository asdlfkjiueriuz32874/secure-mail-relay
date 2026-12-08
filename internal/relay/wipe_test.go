package relay

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
)

// Issue #20: Remote-Wipe. Für einen Token mit Wipe-Eintrag liefert
// /v1/config die Anweisung (smc-config.v2), der Tunnel ist gesperrt.
func TestWipeAnweisung(t *testing.T) {
	tokA, _ := auth.NewToken()
	tokB, _ := auth.NewToken()
	tokC, _ := auth.NewToken()
	geheim, _ := auth.NewToken()
	e := newEnv(t, func(o *Options) {
		o.Tokens, _ = auth.NewStore([]auth.Entry{
			{Name: "alice", SHA256: auth.Hash(tokA)},
			{Name: "bob", SHA256: auth.Hash(tokB)},
			{Name: "carol", SHA256: auth.Hash(tokC)},
		})
		o.Configs = map[string]string{"carol": clientConfig(t, "carol", geheim)}
		o.Wipe = map[string]string{"alice": "managed", "bob": "all"}
	})
	for _, c := range []struct{ tok, scope string }{{tokA, "managed"}, {tokB, "all"}} {
		resp, body := e.getConfig(c.tok)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %v", c.scope, resp.StatusCode, resp.Header)
		}
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		want := `{"version":2,"wipe":{"scope":"` + c.scope + `"}}`
		if string(body) != want {
			t.Fatalf("Antwort %s, erwartet %s", body, want)
		}
	}
	// Andere Tokens unverändert: Config Version 1.
	resp, body := e.getConfig(tokC)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"version":1`) || strings.Contains(string(body), "wipe") {
		t.Fatalf("carol: %d %s", resp.StatusCode, body)
	}
	log := e.logbuf.String()
	if !strings.Contains(log, "fernlöschen ausgeliefert") || !strings.Contains(log, "client=alice") ||
		!strings.Contains(log, "umfang=managed") || !strings.Contains(log, "umfang=all") {
		t.Fatalf("Auslieferung nicht protokolliert: %s", log)
	}
	for _, s := range []string{tokA, tokB, tokC, geheim} {
		if strings.Contains(log, s) {
			t.Fatal("Log enthält Token oder Passwort")
		}
	}
}

func TestWipeNurMitGueltigemToken(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Wipe = map[string]string{"laptop": "all"} })
	falsch, _ := auth.NewToken()
	for _, tok := range []string{"", falsch} {
		resp, body := e.getConfig(tok)
		if resp.StatusCode != http.StatusUnauthorized || strings.Contains(string(body), "wipe") {
			t.Fatalf("ohne gültiges Token: %d %s", resp.StatusCode, body)
		}
	}
	if strings.Contains(e.logbuf.String(), "fernlöschen ausgeliefert") {
		t.Fatal("Wipe ohne Token ausgeliefert")
	}
}

func TestWipeSperrtTunnel(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Wipe = map[string]string{"laptop": "managed"} })
	_, resp, err := e.dial(e.token, true)
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("erwartet 403, %v", err)
	}
	if !strings.Contains(e.logbuf.String(), "grund=fernlöschen") {
		t.Fatal("Ablehnung nicht protokolliert")
	}
	// Ohne Wipe-Eintrag funktioniert der Tunnel weiter.
	ok := newEnv(t, nil)
	c := ok.connect()
	_ = c.CloseNow()
}

func TestWipeUnbekannterUmfang(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Wipe = map[string]string{"laptop": "alles"} })
	resp, body := e.getConfig(e.token)
	if resp.StatusCode != http.StatusInternalServerError || strings.Contains(string(body), "wipe") {
		t.Fatalf("erwartet 500, %d %s", resp.StatusCode, body)
	}
}
