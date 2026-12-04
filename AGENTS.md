# Arbeitsregeln für KI-Assistenten (secure-mail-relay)

Es gelten die Regeln aus `asdlfkjiueriuz32874/secure-mail-client`
(`AGENTS.md`), sinngemäß für Go. Kurzfassung:

1. Änderungen nur auf einem Branch mit Pull Request; die KI merged nie und
   gibt sich nie selbst frei.
2. Im PR: Nutzerfall, betroffene Daten, Vertrauensgrenze, sicherer
   Fehlerzustand, neue Abhängigkeiten (Version, Quelle, Lizenz,
   Alternativen), Negativtests, ausgeführte Befehle, offene Risiken.
3. Scanbefunde (gosec, golangci-lint, govulncheck) werden an der Ursache
   behoben, nie unterdrückt (kein `#nosec`, kein `//nolint`).
4. Prüfungen, Tests und Schutzregeln werden nie abgeschaltet oder
   abgeschwächt. Actions an volle Commit-SHAs gebunden.
5. Nie Nutzdaten, Tokens oder Kopfzeilen protokollieren. Tokens nur als
   SHA-256 speichern.
6. Ziele immer prüfen (Ports, Allowlist, keine privaten Adressen ohne
   ausdrückliche Freigabe).
7. Tests nur mit synthetischen Daten (`example.org`), Tokens zur Laufzeit
   erzeugen.
8. Protokolländerungen nur mit neuer Version in `PROTOCOL.md` und
   abgestimmt mit dem Client.
