// Befehl smc-relay: WebSocket-Relay für den Secure Mailclient.
//
//	smc-relay serve -config /etc/smc-relay/config.json
//	smc-relay token -name laptop [-seal klartext.json -out laptop.config.json]
//	smc-relay seal -in klartext.json -out laptop.config.json   (Token über stdin)
//	SMC_RELAY_TOKEN=… smc-relay seal -in - -out -              (Automatisierung)
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/clientconfig"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/config"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/relay"
	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/target"
)

// version wird beim Bauen gesetzt (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "token":
		err = token(os.Args[2:])
	case "seal":
		err = seal(os.Args[2:], os.Stdin)
	case "version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Aufruf: smc-relay serve -config <datei> | token -name <client> [-seal <klartext.json> -out <datei>] | seal -in <klartext.json|-> -out <datei|-> [-token-env NAME] (Token aus $SMC_RELAY_TOKEN oder stdin) | version")
}

func token(args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	name := fs.String("name", "", "Name des Clients (z. B. laptop-andreas)")
	in := fs.String("seal", "", "Klartext-Config (smc-config.v1), die für dieses Token verschlüsselt wird; - = stdin")
	out := fs.String("out", "", "Zieldatei der verschlüsselten Config (wird neu angelegt)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name fehlt")
	}
	if (*in == "") != (*out == "") {
		return errors.New("-seal und -out nur zusammen")
	}
	if *out == "-" {
		// stdout trägt hier das neue Token; die Config gehört in eine Datei.
		return errors.New("-out - ist bei token nicht möglich (das Token steht auf stdout)")
	}
	t, err := auth.NewToken()
	if err != nil {
		return err
	}
	if *in != "" {
		if err := sealTo(t, *in, *out, os.Stdin); err != nil {
			return err
		}
	}
	fmt.Println("Token (nur jetzt sichtbar, im Client eintragen):")
	fmt.Println(t)
	fmt.Println()
	fmt.Println("Eintrag für \"tokens\" in der Konfiguration:")
	fmt.Printf("{\"name\": %q, \"sha256\": %q}\n", *name, auth.Hash(t))
	if *in != "" {
		fmt.Println()
		fmt.Println("Eintrag für \"configs\" (verschlüsselt, nur mit diesem Token lesbar):")
		fmt.Printf("%q: %q\n", *name, *out)
		fmt.Println("Die Klartext-Datei danach sicher löschen.")
	}
	return nil
}

// Für Tests austauschbar: Standardausgabe und Umgebung.
var (
	stdout io.Writer = os.Stdout
	getenv           = os.Getenv
)

// defaultSealEnvVar ist die Umgebungsvariable, aus der „seal“ das Token liest
// (Issue #26, für Automatisierung).
const defaultSealEnvVar = "SMC_RELAY_TOKEN"

// seal verschlüsselt eine Klartext-Config für ein vorhandenes Token.
//
// Token: aus der Umgebungsvariable (Standard SMC_RELAY_TOKEN, -token-env),
// sonst von stdin; nie als Argument (Shell-Historie, Prozessliste).
// -in -: Klartext-Config von stdin (dann ist die Variable Pflicht).
// -out -: verschlüsselte Config auf stdout; Meldungen gehen auf stderr.
func seal(args []string, stdin io.Reader) error {
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	in := fs.String("in", "", "Klartext-Config (smc-config.v1); - = stdin")
	wipe := fs.String("wipe", "", "statt -in: versiegelte Wipe-Anweisung mit Umfang managed oder all (Issue #29)")
	out := fs.String("out", "", "Zieldatei der verschlüsselten Config (wird neu angelegt); - = stdout")
	tokenEnv := fs.String("token-env", defaultSealEnvVar, "Umgebungsvariable mit dem Token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || (*in == "") == (*wipe == "") {
		return errors.New("-out und genau eines von -in oder -wipe angeben")
	}
	if *tokenEnv == "" {
		return errors.New("-token-env darf nicht leer sein")
	}
	t := strings.TrimSpace(getenv(*tokenEnv))
	if t == "" {
		if *in == "-" {
			return fmt.Errorf("bei -in - kommt die Config von stdin: Token über die Umgebungsvariable %s übergeben", *tokenEnv)
		}
		fmt.Fprintln(os.Stderr, "Token eingeben (eine Zeile):")
		line, err := bufio.NewReader(io.LimitReader(stdin, 256)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return errors.New("token nicht lesbar")
		}
		t = strings.TrimSpace(line)
	}
	if t == "" {
		return errors.New("token fehlt")
	}
	if *wipe != "" {
		id, err := sealWipeTo(t, *wipe, *out, now())
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Wipe-Anweisung %q versiegelt (Kennung %s); unter \"wipe\" und \"wipe_files\" eintragen.\n", *wipe, id)
		return nil
	}
	if err := sealTo(t, *in, *out, stdin); err != nil {
		return err
	}
	ziel := *out
	if ziel == "-" {
		ziel = "stdout"
	}
	fmt.Fprintf(os.Stderr, "Verschlüsselt: %s (sha256 des Tokens: %s). Die Klartext-Config danach sicher löschen.\n", ziel, auth.Hash(t))
	return nil
}

// now ist die Uhr für „seal -wipe“ (Tests ersetzen sie).
var now = time.Now

// sealWipeTo versiegelt eine Wipe-Anweisung und schreibt sie wie sealTo
// (Datei 0600, nie überschreiben; "-" = stdout). Gibt die Kennung zurück.
func sealWipeTo(token, scope, out string, at time.Time) (string, error) {
	sealed, id, err := clientconfig.SealWipe(token, scope, at)
	if err != nil {
		return "", err
	}
	return id, writeSealed(sealed, out)
}

// writeSealed schreibt eine versiegelte Datei (0600, nie überschreiben)
// oder auf stdout ("-").
func writeSealed(sealed []byte, out string) error {
	if out == "-" {
		if _, err := stdout.Write(append(sealed, '\n')); err != nil {
			return errors.New("stdout nicht schreibbar")
		}
		return nil
	}
	f, err := os.OpenFile(filepath.Clean(out), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("zieldatei nicht anlegbar (existiert sie schon?)")
	}
	if _, err := f.Write(append(sealed, '\n')); err != nil {
		_ = f.Close()
		return errors.New("zieldatei nicht schreibbar")
	}
	return f.Close()
}

// sealTo liest und prüft die Klartext-Config, verschlüsselt sie für das
// Token und legt die Zieldatei neu an (0600, nie überschreiben). "-" als
// Quelle liest stdin (höchstens clientconfig.MaxBytes), "-" als Ziel
// schreibt auf stdout.
func sealTo(token, in, out string, stdin io.Reader) error {
	var plain []byte
	var err error
	if in == "-" {
		if stdin == nil {
			return errors.New("stdin nicht verfügbar")
		}
		plain, err = io.ReadAll(io.LimitReader(stdin, clientconfig.MaxBytes+1))
	} else {
		plain, err = os.ReadFile(filepath.Clean(in))
	}
	if err != nil {
		return errors.New("klartext-config nicht lesbar")
	}
	sealed, err := clientconfig.Seal(token, plain)
	if err != nil {
		return err
	}
	return writeSealed(sealed, out)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := fs.String("config", "/etc/smc-relay/config.json", "Konfigurationsdatei")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	store, err := auth.NewStore(cfg.Tokens)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	r := relay.New(relay.Options{
		Tokens: store,
		Policy: &target.Policy{
			AllowedPorts: cfg.AllowedPorts,
			AllowedHosts: cfg.AllowedHosts,
			AllowPrivate: cfg.AllowPrivate,
			DialTimeout:  time.Duration(cfg.DialTimeout),
		},
		MaxPerToken: cfg.MaxPerToken,
		MaxTotal:    cfg.MaxTotal,
		IdleTimeout: time.Duration(cfg.IdleTimeout),
		MaxDuration: time.Duration(cfg.MaxDuration),

		AuthFailPerMinute: cfg.AuthFailPerMinute,
		Configs:           cfg.Configs,
		Wipe:              cfg.Wipe,
		WipeFiles:         cfg.WipeFiles,
		Log:               log,
	})
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           r.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    16 * 1024,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() {
		log.Info("relay startet", "listen", cfg.Listen, "tls", cfg.TLSCert != "", "version", version)
		for _, name := range cfg.PlaintextConfigs() {
			log.Warn("Klartext-Config: Clients ab #184 nehmen sie nicht mehr an; mit „smc-relay seal“ verschlüsseln", "client", name)
		}
		for _, name := range cfg.UnsealedWipes() {
			log.Warn("Remote-Wipe ohne versiegelte Anweisung: Clients ab #184 führen ihn nicht aus; mit „smc-relay seal -wipe“ erzeugen und unter wipe_files eintragen", "client", name)
		}
		if cfg.PlainOnNetwork() {
			log.Warn("Klartext-HTTP auf allen Schnittstellen (allow_plain_http): nur hinter einem TLS-Load-Balancer in einem vertrauenswürdigen Netz betreiben", "listen", cfg.Listen)
		}
		if cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		log.Info("relay stoppt")
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	}
}
