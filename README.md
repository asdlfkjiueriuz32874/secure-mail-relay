<p align="center"><img src="docs/bilder/header.png" alt="secure-mail-relay: Der Client baut einen wss-Tunnel zum Relay auf, der Relay verbindet per TCP mit dem Mail- bzw. DAV-Server; TLS läuft durchgehend vom Client bis zum Zielserver" width="100%"></p>

# secure-mail-relay

WebSocket-Relay (wss://) für den Secure Mailclient. Der Client kann alle
Verbindungen (IMAP, SMTP, Kalender/Kontakte per HTTPS, Schlüsselsuche,
Bilder) über diesen Dienst leiten. Der Relay reicht die Bytes 1:1 durch;
die TLS-Sitzung zum Mail- bzw. DAV-Server endet erst am Zielserver. Der
Betreiber sieht nur Ziel, Zeitpunkte und Datenmenge, nie Inhalte oder
Zugangsdaten. Protokoll: [PROTOCOL.md](PROTOCOL.md).

## So arbeitet der Relay

1. **Client verbindet sich** per `wss://` mit dem Relay und meldet sich mit seinem Token an (eines je Gerät).
2. **Relay prüft das Ziel**: nur erlaubte Ports und Hosts, keine privaten oder internen Adressen.
3. **Relay reicht die Bytes durch.** Die TLS-Verbindung zum Mail- bzw. DAV-Server baut der Client selbst auf; Inhalte und Passwörter sieht der Relay nicht.
4. **Optional liefert der Relay Konfiguration aus**: Mail- und DAV-Konten, verschlüsselt mit einem Schlüssel aus dem Token des Clients, sowie versiegelte Remote-Wipe-Anweisungen.

### Im Client

![Secure Mailclient, Einstellungen → Relay: Adresse, Token, Verbindungsstatus und Vorschau der vom Relay gelieferten Konten](docs/bilder/client-relay-einstellungen.png)

Im Client (Einstellungen → Relay) trägst du Adresse und Token ein. „Konfiguration laden“ zeigt vor dem Anwenden, welche Konten eingerichtet oder aktualisiert werden. So eingerichtete Einträge sind im Client schreibgeschützt.

### Auf dem Server

![Terminal: smc-relay token mit -seal legt einen Client an und verschlüsselt seine Konfiguration; Token unkenntlich gemacht](docs/bilder/terminal-token-seal.png)

Ein Befehl legt einen neuen Client an und verschlüsselt gleich seine Konfiguration. Auf dem Relay liegen danach nur der Hash des Tokens und der verschlüsselte Block (Details unter [Client-Konfiguration ausliefern](#client-konfiguration-ausliefern)).

Die Bilder zeigen ausschließlich Beispieldaten (`example.org`, `example.com`).

## Einrichten (Linux, systemd)

1. Bauen: `CGO_ENABLED=0 go build -trimpath -o smc-relay ./cmd/smc-relay`
   und nach `/usr/local/bin/` kopieren.
2. Nutzer: `useradd --system --no-create-home smc-relay`
3. Token je Client erzeugen:

   ```sh
   smc-relay token -name laptop-andreas
   ```

   Das Token wird nur einmal angezeigt und im Client eingetragen
   (Einstellungen → Sicherheit → Relay). In die Konfiguration kommt nur
   die ausgegebene Zeile mit `sha256`.
4. Konfiguration nach `/etc/smc-relay/config.json` (Vorlage:
   `deploy/config.example.json`), Rechte `640 root:smc-relay`.
   TLS-Zertifikat und -Schlüssel (z. B. Let's Encrypt) nach
   `/etc/smc-relay/tls/`, lesbar für `smc-relay`.
5. Dienst: `deploy/smc-relay.service` nach `/etc/systemd/system/`, dann
   `systemctl enable --now smc-relay`.
6. Prüfen: `curl https://relay.example.org/healthz` → `ok`.

## Docker

```sh
docker build -t smc-relay --build-arg VERSION=0.1.0 .
docker run -d --name smc-relay -p 443:8443 \
  -v /etc/smc-relay:/etc/smc-relay:ro smc-relay
```

Im Container `"listen": ":8443"` setzen (läuft ohne root, Port 8443).

Fertige Images (linux/amd64 und linux/arm64) baut `release.yml`:

```sh
docker pull reg.h2-invent.com/secure-mail-client/relay:<version>   # oder :latest
docker run --rm reg.h2-invent.com/secure-mail-client/relay:<version> version
```

Das Image enthält keine Konfiguration und keine Secrets; `config.json`,
Zertifikate und Client-Konfigurationen werden eingebunden (siehe oben).

## Hinter einem Reverse-Proxy

Ohne `tls_cert`/`tls_key` lauscht der Relay nur auf Loopback
(z. B. `"listen": "127.0.0.1:8080"`). Der Proxy terminiert TLS und muss
WebSocket-Upgrades durchreichen und lange Verbindungen erlauben
(Leerlauf > 120 s, z. B. nginx `proxy_read_timeout 300s`).

### Im Container hinter einem externen Load Balancer (Klartext intern)

Im Container erreicht die Docker-Portweiterleitung keine Loopback-Adresse.
Beendet ein externer Load Balancer TLS (z. B. Let's Encrypt) und leitet
intern per HTTP weiter, `allow_plain_http` setzen:

```json
{ "listen": ":8080", "allow_plain_http": true, "auth_fail_per_minute": 0, "tokens": [ … ] }
```

```sh
docker run -d --name smc-relay --restart unless-stopped \
  -p 10.0.0.5:8080:8080 -v /etc/smc-relay:/etc/smc-relay:ro \
  reg.h2-invent.com/secure-mail-client/relay:latest
iptables -I DOCKER-USER -p tcp --dport 8080 ! -s <IP-des-Load-Balancers> -j DROP
```

Risiko: Zwischen Load Balancer und Relay laufen Token und Tunnel
unverschlüsselt. Nur in einem vertrauenswürdigen internen Netz und nur
für den Load Balancer erreichbar betreiben (Port an die interne Adresse
binden, Firewall-Kette `DOCKER-USER`). Der Relay warnt beim Start.
Hinter dem Load Balancer sehen alle Clients dieselbe IP:
`auth_fail_per_minute` auf `0` setzen und im Load Balancer begrenzen.

## Konfiguration

| Feld | Standard | Bedeutung |
| --- | --- | --- |
| `listen` | `:443` | Adresse |
| `tls_cert`, `tls_key` | – | PEM-Dateien; ohne nur Loopback (außer `allow_plain_http`) |
| `allow_plain_http` | `false` | Klartext-HTTP auf allen Adressen erlauben (nur hinter TLS-Load-Balancer im internen Netz, siehe oben) |
| `tokens` | – | `{name, sha256}` je Client |
| `allowed_ports` | 993, 143, 465, 587, 443 | erlaubte Zielports |
| `allowed_hosts` | alle | exakte Namen oder `*.domain` |
| `allow_private` | `false` | private/interne Ziele erlauben |
| `max_per_token` / `max_total` | 20 / 500 | gleichzeitige Tunnel |
| `idle_timeout` | `120s` | ohne Frame (auch Ping) beenden |
| `max_duration` | `24h` | Höchstdauer eines Tunnels |
| `dial_timeout` | `10s` | TCP-Aufbau zum Ziel |
| `auth_fail_per_minute` | 30 | fehlgeschlagene Anmeldungen je IP und Minute, danach 429 bis Minutenende; `0` = aus (hinter einem Reverse-Proxy dort begrenzen) |
| `configs` | – | Token-Name → Datei mit der Client-Konfiguration (`GET /v1/config`, Schema in `PROTOCOL.md`) |
| `wipe` | – | Token-Name → Umfang des Remote-Wipe: `managed` oder `all` (siehe unten); nicht zugleich in `configs` |
| `wipe_files` | – | Token-Name → Datei mit der versiegelten Wipe-Anweisung (siehe unten) |

Unbekannte Felder sind ein Fehler (Tippfehler fallen auf).

### Client-Konfiguration ausliefern

Der Client kann Konten und DAV-Server vom Relay laden (Einstellungen →
Relay). Je Token-Name eine Datei, Beispiel `deploy/client-config.example.json`:

```json
"configs": { "laptop-beispiel": "/etc/smc-relay/configs/laptop-beispiel.json" }
```

Die Dateien enthalten Passwörter: Rechte `0600`, Eigentümer der
Relay-Benutzer. Sie werden beim Start und bei jedem Abruf geprüft;
Änderungen wirken ohne Neustart. Der Inhalt erscheint nie im Log.

#### Verschlüsselt ablegen (empfohlen, `smc-config.v4`)

Die Config wird mit einem Schlüssel verschlüsselt, der aus dem Token des
Clients abgeleitet ist (HKDF-SHA256, XChaCha20-Poly1305). Auf dem Relay
liegt nur der verschlüsselte Block; da der Relay vom Token nur
`sha256(token)` kennt, kann er ihn nicht entschlüsseln. Nur der Client mit
dem Token kann es.

- Neuer Client: Token erzeugen und die Klartext-Config gleich verschlüsseln:

  ```sh
  smc-relay token -name laptop-beispiel -seal laptop-beispiel.klartext.json \
    -out /etc/smc-relay/configs/laptop-beispiel.json
  ```

- Vorhandenes Token (z. B. bestehende Clients umstellen oder Config ändern):
  Token über die Standardeingabe, nie als Argument:

  ```sh
  smc-relay seal -in laptop-beispiel.klartext.json \
    -out /etc/smc-relay/configs/laptop-beispiel.neu.json
  ```

- Automatisierung (z. B. CI, Ansible): Token aus der Umgebungsvariable
  `SMC_RELAY_TOKEN` (Name mit `-token-env` änderbar), Klartext-Config von
  stdin (`-in -`), Ergebnis auf stdout (`-out -`; Meldungen auf stderr):

  ```sh
  SMC_RELAY_TOKEN="$TOKEN" smc-relay seal -in - -out - \
    < laptop-beispiel.klartext.json > laptop-beispiel.json
  ```

  Bei `-in -` ist die Umgebungsvariable Pflicht (stdin trägt die Config).
  Das Token steht nie in den Argumenten. Hinweis: Umgebungsvariablen sind
  für Prozesse desselben Benutzers lesbar; Variable nur für diesen Aufruf
  setzen. `smc-relay token -seal -` liest die Klartext-Config ebenfalls von
  stdin (Ziel dann eine Datei, da stdout das neue Token trägt).

Die Klartext-Config wird vorher geprüft; die Zieldatei wird neu mit `0600`
angelegt und nie überschrieben. Danach den Pfad in `configs` eintragen und
die Klartext-Datei sicher löschen. Wer die Config später ändern will,
braucht das Token des Clients oder gibt einen neuen Token aus (der Client
übernimmt einen neuen Token erst, wenn der Relay ihn bestätigt).

Klartext-Configs (`smc-config.v1`) liefert der Relay für ältere Clients
weiter aus; aktuelle Clients (ab Client #184) nehmen sie nicht mehr an. Der
Relay warnt beim Start je Klartext-Config („Klartext-Config: Clients ab #184
…“). Verschlüsselte Dateien erkennt er am
Attribut `"encrypted": true`; eine defekte verschlüsselte Datei wird nie als
Klartext behandelt (Startfehler bzw. `500`).

### Remote-Wipe

Wird die Config eines Nutzers entfernt, kann der Betreiber den Client
anweisen, Konten zu löschen. Dazu den Eintrag aus `configs` entfernen, den
Token **nicht** löschen (der Client braucht ihn, um die Anweisung
abzuholen) und den Umfang eintragen:

```json
"wipe": { "laptop-beispiel": "managed" }
```

- `managed`: Der Client löscht die vom Relay bereitgestellten Mail- und
  DAV-Konten.
- `all`: Der Client löscht alle Konten und den Tresor mit allen lokalen
  Daten und startet bei der Einrichtung.

Aktuelle Clients (ab Client #184) führen nur versiegelte Anweisungen aus.
Der Relay kennt das Token nur als Hash und kann sie nicht selbst
versiegeln; der Betreiber erzeugt sie mit dem Token des Clients:

```sh
SMC_RELAY_TOKEN="$TOKEN" smc-relay seal -wipe managed -out wipe-laptop.json
```

und trägt sie zusätzlich ein:

```json
"wipe": { "laptop-beispiel": "managed" },
"wipe_files": { "laptop-beispiel": "/etc/smc-relay/wipe-laptop.json" }
```

Jede Anweisung hat eine zufällige Einmal-Kennung; der Client führt sie
höchstens einmal aus. Für einen erneuten Wipe eine neue Anweisung
versiegeln. Ohne `wipe_files` liefert der Relay die Klartext-Anweisung für
ältere Clients und warnt beim Start. Den Umfang legt allein der Relay
fest; der Client führt ihn vollständig aus (keine Begrenzung im Client).

Der Client fragt beim Entsperren und danach stündlich nach; der Tunnel ist
für diesen Token gesperrt (403). Jede Auslieferung steht im Log
(„fernlöschen ausgeliefert“, Token-Name, IP, Umfang). Änderungen an
`config.json` wirken nach einem Neustart des Relay. Ist der Client
gelöscht, kann der Token entfernt werden.

## Sicherheit

- Tokens nur als SHA-256 in der Konfiguration, Vergleich in konstanter Zeit.
- Ziele: nur erlaubte Ports; Name wird einmal aufgelöst und die geprüfte
  Adresse verbunden; private, Loopback-, Link-Local-, CGNAT- und
  Multicast-Adressen sind verboten (Schutz des internen Netzes).
- Protokoll ohne Nutzdaten, Tokens oder Kopfzeilen.
- Keine Kompression auf dem WebSocket.
- Vertrauensmodell (Issue #28): Verschlüsselte Configs (`smc-config.v4`)
  schützen gegen passive Leser der Relay-Festplatte (dort liegen nur
  Token-Hashes und Ciphertext). Der Schlüssel stammt aus dem Bearer-Token.
  Ein aktiv betriebener Relay oder ein TLS-Endpunkt, der den Client-Verkehr
  terminiert, sieht das Token und kann damit Configs entschlüsseln,
  ersetzen und Wipe-Anweisungen versiegeln. Betreiber und TLS-Endpunkt
  sind daher voll vertrauenswürdig.

## Entwicklung

```sh
go vet ./... && go test -race ./...
```

CI: gofmt, go vet, Tests mit Race-Detector, golangci-lint, gosec,
govulncheck, Binaries für linux/darwin × amd64/arm64.

## Releases

`release.yml` vergibt Versionen mit
[H2-invent/action-compute-tag](https://github.com/H2-invent/action-compute-tag)
(kein Upmerge):

- Pull Request gegen `main`: Vorschau-Version `<letzter Tag>-<run_id>` in der
  Zusammenfassung; kein Tag, kein Release.
- Merge nach `main`: nächste Patch-Version (aus `release/X.Y`: `X.Y.0`),
  Binaries `smc-relay-X.Y.Z-<os>-<arch>` mit SHA-256-Datei, Tag `X.Y.Z` und
  GitHub-Release.
- Manuell auf `main`: Vorschau-Build als Artefakte, ohne Tag.
- Container-Image `<REGISTRY_URL>/secure-mail-client/relay`
  (Registry `reg.h2-invent.com`): im Pull Request nur gebaut und geprüft
  (Rauchtest `version`), nach dem Merge als `:X.Y.Z` und `:latest`
  gepusht, manuell nur mit `push_image: true` (Vorschau-Tag, ohne `latest`).
  Benötigte Repo-Secrets: `REGISTRY_URL` (nur Host, z. B.
  `reg.h2-invent.com`), `REGISTRY_USERNAME`, `REGISTRY_PASSWORD`.

Erster Tag: `0.1.0`. `smc-relay version` zeigt die eingebaute Version.
