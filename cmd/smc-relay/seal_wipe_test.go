package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/clientconfig"
)

// Issue #29: „seal -wipe“ versiegelt eine Wipe-Anweisung für das Token.
func TestSealWipe(t *testing.T) {
	tok, _ := auth.NewToken()
	out := umgebung(t, map[string]string{"SMC_RELAY_TOKEN": tok})
	if err := seal([]string{"-wipe", "all", "-out", "-"}, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
	w, err := clientconfig.OpenWipe(tok, bytes.TrimSpace(out.Bytes()))
	if err != nil || w.Wipe.Scope != "all" {
		t.Fatalf("%v %+v", err, w)
	}
}

func TestSealWipeFehler(t *testing.T) {
	tok, _ := auth.NewToken()
	umgebung(t, map[string]string{"SMC_RELAY_TOKEN": tok})
	for _, args := range [][]string{
		{"-wipe", "alles", "-out", "-"},
		{"-wipe", "all"},
		{"-wipe", "all", "-in", "-", "-out", "-"},
	} {
		if err := seal(args, strings.NewReader("")); err == nil {
			t.Errorf("angenommen: %v", args)
		}
	}
}
