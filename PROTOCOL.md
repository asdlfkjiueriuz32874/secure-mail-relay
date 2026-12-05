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

## Protokollierung

Je Tunnel: Kennung, Token-Name, Ziel `host:port`, Dauer, Bytes je
Richtung, Ende-Grund. Nie Nutzdaten, nie Tokens, nie Kopfzeilen.
