# PK95 DNS

DNS-Filter für das ganze Netz, nach dem Vorbild von AdGuard Home und Pi-hole: Er beantwortet die DNS-Anfragen
aller Geräte, blockiert Werbung, Tracker und unerwünschte Dienste, beantwortet eigene Zonen und Einträge und
fragt alles andere verschlüsselt bei Quad9 oder Cloudflare an. Für Heimnetze und kleine Büros.

Teil von PK95 – läuft eigenständig oder unter [PK95 Core](https://github.com/PhilippKuhlmann/pk95core). Mehr auf [pk95.de](https://pk95.de/produkte/dns/). Online ausprobieren: [Demo](https://dns.demo.pk95.de/) mit Beispieldaten, sie setzt sich jede volle Stunde zurück.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
  <img alt="PK95 DNS: Übersicht mit Anfragen, Sperren, Cache-Anteil und Zeitverlauf" src="docs/screenshots/overview-light.png">
</picture>

## Funktionen

- **Blocklisten** im Adblock-, Hosts- und Domain-Format, mit Katalog bekannter Listen (AdGuard, OISD, HaGeZi,
  Steven Black …), täglich aktualisiert. Dazu **eigene Regeln**, Sperren und Freigeben mit einem Klick aus dem
  Abfrageprotokoll.
- **Dienste sperren:** über 80 Dienste mit einem Schalter, etwa TikTok, Instagram, YouTube, Netflix, Steam und
  ChatGPT. **Pornoseiten, Glücksspiel sowie VPN und Proxys** nach täglich aktualisierten Listen, für das ganze Netz
  oder nur für einzelne Clients. **SafeSearch** für Google, Bing, DuckDuckGo, YouTube, Yandex und Pixabay.
- **Eigene DNS-Zonen und -Einträge** wie ein vollwertiger DNS-Server: A, AAAA, CNAME, MX, TXT, SRV und PTR,
  auch Platzhalter und Rückwärtsauflösung.
- **Bedingte Weiterleitung**, etwa `fritz.box` an den Router oder die AD-Domäne an den Domain Controller.
- **Verschlüsselte Upstreams** über DNS-over-HTTPS, DNS-over-TLS, DNS-over-QUIC und DoH über HTTP/3, mit
  Lastverteilung und Ersatz-Servern. Zertifikate werden immer geprüft.
- **Länder:** Statistik, in welche Länder die Anfragen des Netzes gehen (durchgelassen und von den Blocklisten
  gestoppt), und Ländersperre. Das Land ist der Standort des antwortenden Servers, bei CDNs oft ein Knoten in
  der Nähe.
- **Clients:** Geräte oder Netze mit eigenen Einstellungen für Filter, SafeSearch und Dienste, zum Beispiel
  ein Kinder-Tablet ohne Pornoseiten.
- **Abfrageprotokoll und Statistik** über 24 Stunden, 7 und 30 Tage, jeweils getrennt nach erlaubt und
  blockiert; **Schutz pausieren** für 1 Minute bis 24 Stunden.
- **Kein offener Resolver:** standardmäßig antworten nur private Netze, Rate-Limit pro Client, CNAME-Cloaking
  wird erkannt.

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/log-dark.png">
  <img alt="PK95 DNS: Abfrageprotokoll" src="docs/screenshots/log-light.png">
</picture>

*Abfragen: jede Anfrage mit Client, Antwort, Land und Upstream, mit einem Klick blockieren oder erlauben.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/records-dark.png">
  <img alt="PK95 DNS: DNS-Einträge" src="docs/screenshots/records-light.png">
</picture>

*DNS-Einträge: eigene Zonen, Einträge und Weiterleitungen, etwa an PK95 AD.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/countries-dark.png">
  <img alt="PK95 DNS: Länder" src="docs/screenshots/countries-light.png">
</picture>

*Länder: wohin die Anfragen gehen, durchgelassen oder geblockt, mit Ländersperre.*

## Demo

Ausprobieren ohne Installation, mit den Beispieldaten der Muster GmbH aus der Demo von PK95 Core:

```sh
docker run --rm -p 8053:8053 -e PK95_DEMO=1 ghcr.io/philippkuhlmann/pk95-dns:1.11.0
```

Dann `http://localhost:8053` öffnen und als `demo` mit dem Passwort `pk95-demo-2026` anmelden. Die Demo belegt
keinen DNS-Port (Host-Netz ist nicht nötig) und baut keine Verbindung nach außen auf: Abfragen, Statistik,
Listen-Updates, Upstream-Test und Länder kommen aus den Beispieldaten und bewegen sich wie echte. **Die Demo
ist nur zum Ansehen:** Seiten, Filter, Suche und Formulare funktionieren, aber Speichern, Ändern und Löschen
beantwortet sie mit „In der Demo nicht möglich.“. Die Daten liegen in einem temporären Ordner, nie im Volume,
und entstehen bei jedem Start neu. Unter PK95 Core wird `PK95_DEMO` ignoriert.

## Installation über PK95 Core (empfohlen)

1. PK95 Core installieren: ein Befehl auf dem Proxmox-Host, siehe
   [PK95 Core → Installation](https://github.com/PhilippKuhlmann/pk95core#installation).
2. In Core links auf **Apps** gehen, unter **Verfügbar** bei „PK95 DNS“ auf **Installieren** klicken.
3. Im Router die IP des Core-LXC als DNS-Server eintragen (bei der Fritz!Box unter *Heimnetz → Netzwerk →
   Netzwerkeinstellungen → IPv4-Einstellungen → Lokaler DNS-Server*, sonst als DNS-Server im DHCP).
4. In Core unter **PK95 DNS → Einstellungen**, Bereich **Weiterleitung nach Domain**, eine Weiterleitung für
   die Domain des Routers (etwa `fritz.box`) auf dessen IP anlegen und den Router als **Server für private
   Adressen** eintragen, damit die Gerätenamen weiter aufgelöst werden.

Core zieht das Image `ghcr.io/philippkuhlmann/pk95-dns`, startet den Container im Core-LXC, spricht über die
API mit ihm und zeigt die Seiten von PK95 DNS in der Seitenleiste (Übersicht, Abfragen, Blocklisten, Eigene
Regeln, DNS-Einträge, Dienste, Länder, Clients, Einstellungen). Updates laufen unter **Apps** oder automatisch
nach der Update-Regel. Der Container läuft im Host-Netz: Er belegt **Port 53 (UDP und TCP) des LXC** und sieht
so die echten Adressen der Geräte; die API lauscht auf Port 8053. Ist Port 53 belegt (etwa durch
`systemd-resolved`), meldet die Übersicht das; Abhilfe in [`docs/operations.md`](docs/operations.md#port-53-ist-belegt).

## Eigenständig installieren (ohne Core)

Voraussetzungen: ein Linux-Server mit Docker und Docker Compose, **Port 53 (UDP und TCP) und Port 8053 frei**.
Das Host-Netz ist Pflicht: Mit Docker-NAT käme jede Anfrage von der Adresse der Bridge, Client-Einstellungen und
Statistik wären wertlos.

Eigenständig hat PK95 DNS eine eigene Weboberfläche im Design von PK95 Core: dieselben neun Seiten wie unter
Core (Übersicht, Abfragen, Blocklisten, Eigene Regeln, DNS-Einträge, Dienste, Länder, Clients, Einstellungen),
hell und dunkel, vom Handy bis zum Desktop. Dazu kommen die Anmeldung (mit Passwort oder Passkey), unter
**Einstellungen → Konto** die Passwortänderung und im Benutzermenü die Seite **Passkeys**. Die Bilder stammen
aus der [Demo](#demo), daher der Demo-Hinweis über jeder Seite.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/standalone-overview-dark.png">
  <img alt="PK95 DNS: eigenständige Übersicht mit Schutzstatus, Kennzahlen und Zeitverlauf" src="docs/screenshots/standalone-overview-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/standalone-log-dark.png">
  <img alt="PK95 DNS: eigenständige Seite Abfragen mit Filtern und Schnellaktionen" src="docs/screenshots/standalone-log-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/standalone-records-dark.png">
  <img alt="PK95 DNS: eigenständige Seite DNS-Einträge mit Zonen, Weiterleitungen und Einträgen" src="docs/screenshots/standalone-records-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/standalone-login-dark.png">
  <img alt="PK95 DNS: eigenständige Anmeldung mit der Grafik, wie PK95 DNS eine Anfrage beantwortet, und der Demo-Anmeldung" src="docs/screenshots/standalone-login-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/standalone-account-dark.png">
  <img alt="PK95 DNS: eigenständige Seite Passkeys" src="docs/screenshots/standalone-account-light.png">
</picture>

`compose.yaml`:

```yaml
services:
  dns:
    image: ghcr.io/philippkuhlmann/pk95-dns:1.11.0
    container_name: pk95-dns
    restart: unless-stopped
    network_mode: host            # Port 53 und 8053 des Hosts, echte Client-Adressen
    environment:
      PK95DNS_LISTEN: 0.0.0.0:8053  # Weboberfläche und API
      PK95DNS_DNS_LISTEN: ":53"     # DNS über UDP und TCP
      PK95_UI_URL: https://dns.example.com  # HTTPS-Adresse der Oberfläche, für Passkeys
      TZ: Europe/Berlin
    volumes:
      - pk95dns_data:/var/lib/pk95dns

volumes:
  pk95dns_data:
```

```sh
docker compose up -d
docker compose exec dns cat /var/lib/pk95dns/initial-admin-password
```

Dann `http://<server>:8053` öffnen, als `admin` mit dem Startpasswort anmelden (das Log nennt beim ersten Start die Datei)
und unter **Einstellungen** ein eigenes Passwort setzen, mindestens 12 Zeichen; die Datei mit dem Startpasswort
verschwindet danach. Anschließend die IP des Servers im Router als DNS-Server eintragen, siehe
[`docs/operations.md`](docs/operations.md#router-einrichten).

- **Daten:** im Volume unter `/var/lib/pk95dns`: Datenbank `pk95dns.db`, Kopien der Blocklisten (`lists/`),
  Länder-Datenbank (`geoip/`).
- **Update:** `docker compose pull && docker compose up -d` (vorher das Image-Tag auf die neue Version setzen).
  Die Datenbank wird beim Start migriert.
- **Sicherung:** Container stoppen und das Volume sichern, siehe
  [`docs/operations.md`](docs/operations.md#eigenständig-sicherung).
- **Anmeldung:** ein Konto `admin`. Die Sitzung liegt in einem HttpOnly-Cookie mit `SameSite=Strict` (hinter
  einem Reverse Proxy mit `X-Forwarded-Proto: https` auch `Secure`); jede ändernde Anfrage braucht das
  CSRF-Token der Sitzung. Nach fünf Fehlversuchen ist die Anmeldung von dieser Adresse 15 Minuten gesperrt.
  Hinter einem Reverse Proxy dessen Adresse in `PK95_TRUSTED_PROXIES` eintragen, sonst gilt die Sperre für alle
  Besucher zusammen.
  Abmelden über das Benutzermenü oben rechts. Passwörter und andere Geheimnisse gehen nie an den Browser.
- **Angemeldet bleiben:** Mit dem Haken hält die Sitzung 30 Tage, auch über einen Neustart des Browsers. Ohne
  ihn endet sie mit dem Browser oder nach zwei Stunden ohne Aktivität. Updates und Neustarts des Containers
  beenden keine Sitzung.
- **Passkeys:** Anmelden mit Fingerabdruck, Gesicht oder Geräte-PIN statt Passwort, einzurichten im
  Benutzermenü unter **Passkeys**. Passkeys brauchen HTTPS, also einen Reverse Proxy mit TLS vor Port 8053,
  und dessen Adresse in `PK95_UI_URL`. Ohne sie zeigt die Anmeldung keinen Passkey-Knopf. Anlegen und Löschen
  verlangen das Passwort der letzten 15 Minuten; das Passwort bleibt als Ersatz gültig.
- Die Weboberfläche läuft nur über HTTP. Port 8053 deshalb nicht ins Internet freigeben; von außen per VPN,
  SSH-Tunnel (`ssh -L 8053:127.0.0.1:8053 root@server`) oder hinter einem Reverse Proxy mit TLS.

## Konfiguration

| Variable | Vorgabe | Bedeutung |
|---|---|---|
| `PK95DNS_LISTEN` | `0.0.0.0:8053` | Weboberfläche und API |
| `PK95DNS_DNS_LISTEN` | `:53` | DNS über UDP und TCP |
| `PK95DNS_DATA_DIR` | `/var/lib/pk95dns` | Datenordner (Datenbank, Listenkopien, Länder-Datenbank, Startpasswort) |
| `TZ` | – | Zeitzone für das Log und die Tagesbalken der 30-Tage-Statistik |
| `PK95DNS_QUERYLOG_MAX_ENTRIES` | `10000000` | Höchstzahl der Einträge im Abfrageprotokoll (etwa 290 Byte je Eintrag, also rund 2,9 GB), damit eine Flut von Anfragen die Platte nicht füllt. Darüber gehen die ältesten Einträge früher, als die Aufbewahrung in den Einstellungen sagt. `0` schaltet die Grenze ab |
| `PK95DNS_GEOIP` | – | `off`: keine Länder-Datenbank laden (keine Länderstatistik, keine Ländersperre) |
| `PK95_UI_URL` | – | HTTPS-Adresse der Oberfläche hinter dem Reverse Proxy, etwa `https://dns.example.com`; schaltet Passkeys ein (zum Testen geht auch `http://localhost:<port>`) |
| `PK95_TRUSTED_PROXIES` | – | Reverse Proxys vor der Oberfläche, deren `X-Forwarded-For` als Besucheradresse für die Sperre nach Fehlversuchen gilt, etwa `192.0.2.10`; IPs oder CIDRs mit Komma. Leer: Der Kopf wird nicht gelesen |
| `PK95_DEMO` | – | `1` (auch `true`, `yes`, `on`): [Demo](#demo) mit Beispieldaten, nur zum Ansehen, ohne DNS-Port, ohne Verbindungen nach außen, ohne Daten im Datenordner; unter Core ignoriert |

Alles Weitere stellt man in der Oberfläche ein. Nachschlagen:

- [`docs/rules.md`](docs/rules.md): Regel-Syntax, eigene Zonen und Einträge, bedingte Weiterleitung
- [`docs/operations.md`](docs/operations.md): Port 53, Router, Betrieb unter Core, Sicherung, Entwicklung
- [`docs/api.md`](docs/api.md): die JSON-API (eigene Oberfläche und Core)
- [`docs/design.md`](docs/design.md): Aufbau, Abfrageablauf, Speicherung

## Entwicklung

```sh
go test -race -count=1 ./...
PK95DNS_LISTEN=127.0.0.1:18053 PK95DNS_DNS_LISTEN=127.0.0.1:15353 PK95DNS_DATA_DIR=./data go run .
dig @127.0.0.1 -p 15353 example.org
```

Mehr, auch zum Core-Modus und zu den Paketen: [`docs/operations.md`](docs/operations.md#entwicklung).

## Lizenz

PK95 DNS ist freie Software unter der [GNU Affero General Public License, Version 3](LICENSE)
(AGPL-3.0-only), Copyright © 2026 Philipp Kuhlmann. Du darfst es nutzen, ändern und weitergeben. Gibst du es weiter
oder bietest du eine geänderte Version über ein Netzwerk an, gehört der Quellcode unter derselben Lizenz dazu.
Mitgelieferte Bibliotheken, Schriften und Daten behalten ihre eigenen Lizenzen.

## Lizenzen der Daten

Die Länderzuordnung nutzt die Datenbank „IP to Country Lite“ von DB-IP, Lizenz
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/): **IP-Geolocation by [DB-IP](https://db-ip.com)**.
PK95 DNS lädt sie monatlich in den Datenordner (`geoip/`) und zeigt den Hinweis in `GET /api/geo`
(`attribution`).
