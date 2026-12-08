// Befehl smc-relay: WebSocket-Relay für den Secure Mailclient.
//
//	smc-relay serve -config /etc/smc-relay/config.json
//	smc-relay token -name laptop
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/asdlfkjiueriuz32874/secure-mail-relay/internal/auth"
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
	fmt.Fprintln(os.Stderr, "Aufruf: smc-relay serve -config <datei> | token -name <client> | version")
}

func token(args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	name := fs.String("name", "", "Name des Clients (z. B. laptop-andreas)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name fehlt")
	}
	t, err := auth.NewToken()
	if err != nil {
		return err
	}
	fmt.Println("Token (nur jetzt sichtbar, im Client eintragen):")
	fmt.Println(t)
	fmt.Println()
	fmt.Println("Eintrag für \"tokens\" in der Konfiguration:")
	fmt.Printf("{\"name\": %q, \"sha256\": %q}\n", *name, auth.Hash(t))
	return nil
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
