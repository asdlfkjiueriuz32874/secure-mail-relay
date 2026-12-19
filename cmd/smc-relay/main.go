// Befehl smc-relay: WebSocket-Relay für den Secure Mailclient.
//
//	smc-relay serve -config /etc/smc-relay/config.json
//	smc-relay token -name laptop [-seal klartext.json -out laptop.config.json]
//	smc-relay seal -in klartext.json -out laptop.config.json   (Token über stdin)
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
	fmt.Fprintln(os.Stderr, "Aufruf: smc-relay serve -config <datei> | token -name <client> [-seal <klartext.json> -out <datei>] | seal -in <klartext.json> -out <datei> (Token über stdin) | version")
}

func token(args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	name := fs.String("name", "", "Name des Clients (z. B. laptop-andreas)")
	in := fs.String("seal", "", "Klartext-Config (smc-config.v1), die für dieses Token verschlüsselt wird")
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
	t, err := auth.NewToken()
	if err != nil {
		return err
	}
	if *in != "" {
		if err := sealFile(t, *in, *out); err != nil {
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

// seal verschlüsselt eine Klartext-Config für ein vorhandenes Token. Das
// Token kommt über stdin (nie als Argument, damit es nicht in der
// Shell-Historie oder Prozessliste steht).
func seal(args []string, stdin io.Reader) error {
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	in := fs.String("in", "", "Klartext-Config (smc-config.v1)")
	out := fs.String("out", "", "Zieldatei der verschlüsselten Config (wird neu angelegt)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" || *out == "" {
		return errors.New("-in und -out fehlen")
	}
	fmt.Fprintln(os.Stderr, "Token eingeben (eine Zeile):")
	line, err := bufio.NewReader(io.LimitReader(stdin, 256)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return errors.New("token nicht lesbar")
	}
	t := strings.TrimSpace(line)
	if t == "" {
		return errors.New("token fehlt")
	}
	if err := sealFile(t, *in, *out); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Verschlüsselt: %s (sha256 des Tokens: %s). Die Klartext-Datei danach sicher löschen.\n", *out, auth.Hash(t))
	return nil
}

// sealFile liest und prüft die Klartext-Config, verschlüsselt sie für das
// Token und legt die Zieldatei neu an (0600, nie überschreiben).
func sealFile(token, in, out string) error {
	plain, err := os.ReadFile(filepath.Clean(in))
	if err != nil {
		return errors.New("klartext-config nicht lesbar")
	}
	sealed, err := clientconfig.Seal(token, plain)
	if err != nil {
		return err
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
			log.Warn("Klartext-Config (übergangsweise): mit „smc-relay seal“ verschlüsseln", "client", name)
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
