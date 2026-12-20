# Relay-Protokoll v1 (`smc-relay.v1`)

Der Relay reicht TCP-Verbindungen des Secure Mailclient über einen
WebSocket (wss://) durch. Er ist ein Roh-Tunnel: Die Bytes von IMAP, SMTP
und HTTPS gehen 1:1 durch. Die TLS-Sitzung zum Mail- bzw. DAV-Server
beginnt im Client und endet am Zielserver; der Relay sieht nur Ziel,
Zeitpunkte und Datenmenge, nie Inhalte oder Zugangsdaten.

## Verbindungsaufbau

1. Client öffnet TLS (≥ 1.2, bevorzugt 1.3) zum Relay und prüft dessen
   Zertifikat (System-CA, optional zusätzlich SHA-256-Pin des
   öffentlichen Schlüssels).
2. WebSocket-Upgrade:

   ```
   GET /v1/tunnel HTTP/1.1
   Host: relay.example.org
   Upgrade: websocket
   Connection: Upgrade
   Sec-WebSocket-Version: 13
   Sec-WebSocket-Key: …
   Sec-WebSocket-Protocol: smc-relay.v1
   Authorization: Bearer <token>
   ```

   - Fehlendes oder falsches Token: `401` ohne Upgrade.
   - Fehlendes Subprotokoll `smc-relay.v1`: `400` ohne Upgrade.
   - Zu viele Verbindungen oder Fehlversuche: `429` ohne Upgrade.
3. Erste Nachricht des Clients: **Textframe**, JSON, höchstens 1 KiB,
   innerhalb von 10 s:

   ```json
   {"v":1,"op":"connect","host":"imap.example.org","port":993}
   {"v":1,"op":"probe"}
   ```

   - `connect`: Relay prüft Ziel und baut TCP auf.
   - `probe`: nur Erreichbarkeit und Token prüfen (Statusanzeige im
     Client); es wird keine Zielverbindung aufgebaut.
4. Antwort des Relays: **Textframe**, JSON:

   ```json
   {"ok":true}
   {"ok":false,"error":"forbidden_target"}
   ```

   Fehlercodes: `bad_request`, `forbidden_target`, `dial_failed`,
   `limit`. Nach einem Fehler schließt der Relay den WebSocket
   (Status 1008 bzw. 1011). Nach `probe` schließt der Relay mit 1000.
5. Danach nur noch **Binärframes** in beide Richtungen; jede Nutzlast
   wird unverändert an die TCP-Verbindung weitergegeben. Textframes
   beenden den Tunnel (1003).

## Ende

- Client schließt den WebSocket → Relay schließt die TCP-Verbindung.
- Zielserver schließt TCP → Relay sendet Close 1000.
- Fehler → Close 1011, TCP wird geschlossen.

## Keepalive und Grenzen

- Client sendet alle 30 s ein WebSocket-Ping. Ohne Frame (auch Ping) für
  `idle_timeout` (Standard 120 s) beendet der Relay den Tunnel. So bleiben
  lange IMAP-IDLE-Verbindungen offen, tote werden erkannt.
- Höchstgröße eines Frames vom Client: 64 KiB.
- Höchstdauer eines Tunnels: `max_duration` (Standard 24 h).
- Gleichzeitige Tunnel je Token (`max_per_token`, Standard 20) und
  insgesamt (`max_total`, Standard 500).
- Fehlgeschlagene Anmeldungen je Absender-IP (`auth_fail_per_minute`,
  Standard 30 je Minute): danach `429 Too Many Requests` bis zum Ende der
  Minute, ohne das Token zu prüfen.

## Zielprüfung

- `host`: DNS-Name oder IP-Adresse, höchstens 253 Zeichen, ohne
  Leer- und Steuerzeichen. `port`: 1–65535.
- Port muss in `allowed_ports` stehen (Standard: 993, 143, 465, 587, 443).
- Optional `allowed_hosts`: exakte Namen oder `*.domain`.
- Der Relay löst den Namen auf und verbindet zur geprüften IP-Adresse
  (kein zweites Auflösen). Private, Loopback-, Link-Local-, CGNAT-,
  Multicast- und unspezifizierte Adressen sind verboten, außer
  `allow_private: true` (Schutz vor Zugriffen ins interne Netz des
  Relays).

## Tokens

- Je Client ein zufälliges Token (32 Byte, Base64url ohne Padding).
- Der Relay speichert nur `sha256(token)` (hex) mit einem Namen; Vergleich
  in konstanter Zeit.
- Der Client speichert das Token im Schlüsselbund des Systems, nie im
  Klartext in Dateien.

## Konfiguration (`GET /v1/config`, Schema `smc-config.v1`)

Ergänzung zu v1 (der Tunnel bleibt unverändert). Der Client kann seine
Konten und DAV-Server vom Relay laden.

- Anfrage: `GET /v1/config` mit `Authorization: Bearer <token>` (dasselbe
  Token wie für den Tunnel). Nur über TLS; ohne Zertifikat lauscht der
  Relay nur auf Loopback hinter einem TLS-Proxy.
- Antworten:
  - `200` mit `Content-Type: application/json`, `Cache-Control: no-store`;
    `accounts` und `dav` sind immer Listen (nicht angegeben: `[]`, nie `null`)
  - `401` ohne oder mit falschem Token
  - `404` keine Config für diesen Token-Namen
  - `429` zu viele Fehlversuche der IP (wie beim Tunnel)
  - `500` Config-Datei defekt (Details nur im Relay-Log, ohne Werte)
- Der Betreiber ordnet je Token-Name eine Datei zu (`"configs"` in
  `config.json`). Die Datei wird beim Start und bei jedem Abruf geprüft.

Schema (Version 1, unbekannte Felder sind ein Fehler, höchstens 256 KiB,
je 20 Einträge):

```json
{
  "version": 1,
  "accounts": [
    {
      "id": "alice-mail",
      "name": "Alice",
      "email": "alice@example.org",
      "username": "alice",
      "password": "…",
      "imap": {"host": "imap.example.org", "port": 993, "security": "tls"},
      "smtp": {"host": "smtp.example.org", "port": 465, "security": "tls"}
    }
  ],
  "dav": [
    {
      "id": "alice-dav",
      "name": "Kalender und Kontakte",
      "url": "https://dav.example.org/",
      "username": "alice",
      "password": "…"
    }
  ]
}
```

- `id`: 1–64 Zeichen `a-z`, `0-9`, `-`, eindeutig über `accounts` und
  `dav`. Der Client erkennt daran Einträge, die vom Relay stammen, und
  aktualisiert sie bei erneutem Abruf statt sie doppelt anzulegen.
- `security`: `tls` oder `starttls`. DAV nur `https://`, ohne
  Zugangsdaten in der Adresse.
- Der Client legt Passwörter nur im Schlüsselbund ab und behandelt diese
  Einträge als schreibgeschützt.

## Aliase (`GET /v1/config`, Schema `smc-config.v3`)

Ergänzung (Issue #22, Client Feature 42). Version 3 ist Version 1 plus ein
optionales Feld `aliases` je Eintrag in `accounts`: weitere Absenderadressen
des Kontos, die der Client in der Absender-Auswahl anbietet.

```json
{
  "version": 3,
  "accounts": [
    {
      "id": "alice-mail",
      "…": "wie Version 1",
      "aliases": [
        {"email": "info@example.org", "name": "Info"},
        {"email": "support@example.org"}
      ]
    }
  ],
  "dav": []
}
```

- `email`: gültige Adresse; höchstens 20 je Konto; ohne Rücksicht auf
  Groß-/Kleinschreibung weder doppelt noch gleich der Kontoadresse.
- `name`: optional, höchstens 100 Zeichen ohne Steuerzeichen.
- Version 1 bleibt gültig, darf aber kein `aliases` enthalten (auch keine
  leere Liste). So erhalten ältere Clients, die Version 3 nicht kennen, nie
  ein Feld, das sie ablehnen; sie lehnen eine Config mit Version 3 als
  Ganzes ab und ändern nichts.
- Der Client übernimmt die Aliase verwalteter Konten schreibgeschützt und
  ersetzt sie bei jedem Anwenden (fehlende Aliase werden entfernt).

## Remote-Wipe (`GET /v1/config`, Schema `smc-config.v2`)

Ergänzung (Issue #20, Client Feature 40). Der Betreiber kann einen Client
anweisen, Konten zu löschen, nachdem er dessen Config entfernt hat.

- Betreiber: `"wipe": {"<token-name>": "managed" | "all"}` in
  `config.json`. Der Token bleibt gültig; ein Name darf nicht zugleich in
  `configs` stehen (Startfehler). Unbekannter Umfang ist ein Startfehler.
- Antwort auf `GET /v1/config` mit diesem Token: `200`, dieselben
  Kopfzeilen wie bei der Config, Inhalt genau:

  ```json
  {"version": 2, "wipe": {"scope": "managed"}}
  ```

  `scope`:
  - `managed`: nur die über den Relay bereitgestellten Mail- und
    DAV-Konten (die der Client über `id` aus `smc-config.v1` kennt)
    samt ihrer Zugangsdaten und lokalen Daten löschen.
  - `all`: alle Mail- und DAV-Konten (auch manuell eingerichtete) samt
    Zugangsdaten im Schlüsselbund, das Relay-Token und den Tresor mit allen
    lokalen Daten löschen; der Client beginnt bei der Einrichtung.
- Ohne oder mit falschem Token gibt es nie eine Wipe-Anweisung (`401`,
  Fehlversuche zählen wie beim Tunnel).
- Tunnel mit diesem Token: `403` vor dem WebSocket-Aufbau.
- Clients prüfen beim Entsperren und danach stündlich, nur entsperrt und
  nur mit gespeichertem Token. Ältere Clients lehnen `version: 2` ab und
  löschen nichts (sicherer Fehlerzustand). Der Client löscht nur auf eine
  vollständig geprüfte Antwort (unbekannte Felder oder Werte: nichts
  löschen) und nie auf `401`, `404`, `5xx` oder Netzfehler.

## Verschlüsselte Konfiguration (`GET /v1/config`, Schema `smc-config.v4`)

Ergänzung (Issue #24, Client #169). Die Config liegt auf dem Relay nur
verschlüsselt; wer nur die gespeicherten Dateien des Relay hat (Token-Hashes
und Ciphertext), kann sie nicht lesen, nur der Client mit dem Token.

Vertrauensmodell (Issue #28): Der Schlüssel stammt aus dem Bearer-Token.
Ein aktiv betriebener Relay oder ein TLS-Endpunkt, der den Client-Verkehr
terminiert, sieht das Token und kann Configs entschlüsseln, ersetzen und
Wipe-Anweisungen versiegeln. Der Schutz gilt gegen passive Leser, nicht
gegen den aktiven Betreiber; dieser ist voll vertrauenswürdig.

- Antwort auf `GET /v1/config`: `200`, dieselben Kopfzeilen wie bei
  `smc-config.v1`, Inhalt genau (Base64url ohne Padding):

  ```json
  {"version": 4, "encrypted": true, "alg": "hkdf-sha256+xchacha20poly1305",
   "salt": "…", "nonce": "…", "ciphertext": "…"}
  ```

- `salt`: 32 Byte, `nonce`: 24 Byte, beide zufällig je Verschlüsselung.
- Schlüssel: `HKDF-SHA256(IKM = Token (32 Byte, aus Base64url), salt,
  info = "smc-config.v4 key")`, 32 Byte.
- Chiffre: XChaCha20-Poly1305 mit `nonce`; zusätzliche Daten
  `smc-config.v4`. Klartext: eine Config nach `smc-config.v1` (bzw. `smc-config.v3`
  mit Aliasen, sobald der Relay sie unterstützt).
- Unbekannte Felder, andere `version`/`alg`, falsche Längen oder ein
  Fehler beim Entschlüsseln: Der Client übernimmt nichts (sicherer
  Fehlerzustand).
- Für ältere Clients liefert der Relay Klartext-Configs weiter als
  `smc-config.v1` (ohne neues Feld). Clients ab #184 nehmen vom Relay nur
  noch `smc-config.v4` an und lehnen Klartext (v1, v2, v3) ab.
  Das Attribut `"encrypted": true` kennzeichnet die verschlüsselte Form.
- Ältere Clients lehnen `version: 4` ab und übernehmen nichts.
- Der Betreiber erzeugt die Datei mit `smc-relay token -seal` oder
  `smc-relay seal` (README).

## Versiegelte Wipe-Anweisung (Fassung 2026-12-20, Issue #29, Client #184)

Clients ab #184 führen Remote-Wipe nur noch versiegelt aus. Antwort auf
`GET /v1/config` ist ein `smc-config.v4`-Rahmen wie oben; der Klartext darin
ist:

```json
{"version": 2, "wipe": {"scope": "managed"}, "id": "w-…", "issued": 1797000000}
```

- `id`: Einmal-Kennung, 16–64 Zeichen `A-Z a-z 0-9 - _` (`smc-relay seal
  -wipe` erzeugt `w-` und 128 Bit Base64url). Der Client führt jede
  Kennung höchstens einmal aus und vermerkt sie vor dem Löschen in seinem
  Protokoll (Replay-Schutz).
- `issued`: Unix-Zeit in Sekunden; höchstens 24 Stunden in der Zukunft.
- Unbekannte Felder oder Werte: nichts löschen.
- Betreiber: `smc-relay seal -wipe managed|all -out <datei>` (Token wie bei
  `seal`), dann `"wipe_files": {"<token-name>": "<datei>"}` zusätzlich zu
  `"wipe"`. Die Datei muss versiegelt sein (Startfehler sonst). Ohne
  Eintrag liefert der Relay die Klartext-Anweisung für ältere Clients und
  warnt beim Start.
- Den Umfang legt allein der Relay fest: Der Client führt jede gültige
  Anweisung vollständig aus und kann den Umfang nicht begrenzen (Client
  #186, Entscheidung 2026-12-20).

## Protokollierung

Je Tunnel beim Öffnen („tunnel geöffnet“): Kennung, Token-Name, Ziel
`host:port`, Zahl offener Tunnel des Tokens und insgesamt. Beim Ende
(„tunnel beendet“): Kennung, Token-Name, Ziel, Dauer, Bytes je Richtung,
Ende-Grund, Zahl der danach noch offenen Tunnel. Je Config-Abruf: Token-Name, IP, ob verschlüsselt
(`verschluesselt`), bei Klartext Anzahl Konten und DAV-Server. Je ausgelieferter Wipe-Anweisung („fernlöschen ausgeliefert“):
Token-Name, IP, Umfang, ob versiegelt (`verschluesselt`; nie die Kennung); je abgelehntem Tunnel eines Wipe-Tokens
(„abgelehnt“, Grund „fernlöschen“): Token-Name, IP. Nie Nutzdaten, nie Tokens, nie Kopfzeilen, nie Config-Inhalte.
