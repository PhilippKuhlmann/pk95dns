# Betrieb und Entwicklung

## Port 53 ist belegt

Auf Debian/Ubuntu mit `systemd-resolved` lauscht dessen Stub-Listener auf `127.0.0.53:53`. Die API läuft
trotzdem, `/api/status` und die Übersicht melden „Port 53 ist belegt“, und PK95 DNS versucht es alle 30
Sekunden erneut. Abhilfe:

```sh
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/pk95dns.conf
ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
systemctl restart systemd-resolved
```

Andere Kandidaten: `dnsmasq`, ein laufendes AdGuard Home oder Pi-hole. `ss -lunp 'sport = :53'` zeigt, wer
den Port belegt.

## Router einrichten

Damit alle Geräte PK95 DNS nutzen, die IP des Servers (unter Core: des Core-LXC) im Router als DNS-Server
eintragen, bei der Fritz!Box unter *Heimnetz → Netzwerk → Netzwerkeinstellungen → IPv4-Einstellungen →
Lokaler DNS-Server*, bei anderen Routern als DNS-Server im DHCP. Die Geräte übernehmen das mit der nächsten
DHCP-Erneuerung (oder WLAN kurz trennen).

Damit `fritz.box` und die Namen der Geräte weiter aufgelöst werden: eine bedingte Weiterleitung
`fritz.box → <IP des Routers>` anlegen und den Router als Server für private Adressen (Rückwärtsauflösung)
eintragen. Details: [`rules.md`](rules.md#bedingte-weiterleitung).

## Unter PK95 Core

- **API auf Port 8053** (8080 belegt Core). Im Core-Modus gibt es keine eigene Oberfläche und kein Login:
  `/api/*` nimmt nur den Token von Core an, die Seiten rendert Core.
- **Ereignisse an Core:** `upstream.down`, `upstream.up`, `lists.update_failed`, `dns.listen_failed`,
  `dns.listen_ok`. Core verschickt daraus die Benachrichtigungen.
- **Sicherung:** Core sichert das Volume `/var/lib/pk95dns` (Datenbank im WAL-Modus, vorher
  `POST /core/backup/prepare`).

## Eigenständig: Sicherung

Container stoppen und das Volume sichern:

```sh
docker compose stop dns
docker run --rm -v pk95dns_pk95dns_data:/data -v "$PWD":/backup debian:trixie-slim \
  tar czf /backup/pk95dns-$(date +%F).tar.gz -C /data .
docker compose start dns
```

Der Name des Volumes richtet sich nach dem Projektordner, `docker volume ls` zeigt ihn.

## Größe des Abfrageprotokolls

Das Abfrageprotokoll hält Einträge so lange, wie unter **Einstellungen → Log aufbewahren** eingestellt (Vorgabe
7 Tage, höchstens 90). Damit eine Flut von Anfragen die Platte nicht füllt, behält es außerdem höchstens
10 Millionen Einträge; ein Eintrag braucht etwa 290 Byte, das sind rund 2,9 GB. Ist die Grenze erreicht, gehen die
ältesten Einträge früher, als die Aufbewahrung sagt, und das Log meldet es. Ein normales Heimnetz bleibt auch bei
90 Tagen weit darunter. Ändern mit `PK95DNS_QUERYLOG_MAX_ENTRIES` (Zahl der Einträge), `0` schaltet die Grenze ab.

## Demo

`PK95_DEMO=1` startet PK95 DNS mit den Beispieldaten der Muster GmbH (wie die Demo von PK95 Core), Anmeldung
`demo` / `pk95-demo-2026`:

```sh
docker run --rm -p 8053:8053 -e PK95_DEMO=1 ghcr.io/philippkuhlmann/pk95-dns:1.11.0
PK95_DEMO=1 PK95DNS_LISTEN=127.0.0.1:18053 go run .   # lokal, ohne root
```

- **Nichts Echtes:** kein DNS-Listener (auch `PK95DNS_DNS_LISTEN` bleibt ungenutzt), keine Upstream-Anfragen,
  keine Listen- oder Länder-Downloads, keine Ereignisse an Core. Alle Verbindungen von PK95 DNS laufen über
  `internal/netguard`; in der Demo ist dieses Tor zu. Abfragen erzeugt die Demo selbst, nach der Tageskurve
  der Beispieldaten, und schickt sie durch den echten Filter in Log und Statistik.
- **Frisch bei jedem Start:** Die Daten entstehen in einem neuen temporären Ordner (`$TMPDIR/pk95dns-demo-*`),
  der beim Beenden gelöscht wird. `PK95DNS_DATA_DIR` und das Volume bleiben unberührt.
- **Nur zum Ansehen:** Jede Anfrage, die etwas speichert, ändert oder löscht, bekommt `403 „In der Demo nicht
  möglich.“`. Die Sperre sitzt an einer Stelle vor allen Routen (`readOnlyDemo` in `internal/api/api.go`); frei
  sind nur An- und Abmelden und der Upstream-Test. Eine neue schreibende Route ist also von selbst gesperrt.
  Einzelheiten: [`api.md`](api.md#demo-mode).
- Unter PK95 Core (`PK95_CORE_MODE=1`) wird `PK95_DEMO` ignoriert; das Log sagt es einmal beim Start.

## Entwicklung

```sh
go test -race -count=1 ./...
test -z "$(gofmt -l .)" && go vet ./...
```

Lokal ohne root auf hohen Ports starten:

```sh
PK95DNS_LISTEN=127.0.0.1:18053 PK95DNS_DNS_LISTEN=127.0.0.1:15353 PK95DNS_DATA_DIR=./data go run .
dig @127.0.0.1 -p 15353 example.org
```

Das Startpasswort steht dann in `./data/initial-admin-password`. Core-Modus zum Testen:
`PK95_CORE_MODE=1 PK95_CORE_TOKEN=<mindestens 32 Zeichen> PK95_CORE_URL=http://127.0.0.1:8080`.

| Paket | Inhalt |
|---|---|
| `internal/dnsserver` | UDP/TCP-Listener, Abfrageablauf, Clients, Rate-Limit, Ländersperre |
| `internal/filter` | Regel-Parser, Regelwerk, Dienste, SafeSearch |
| `internal/records` | DNS-Zonen und -Einträge: Prüfung und Antwort-Index |
| `internal/upstream` | DNS, DoT, DoH, DoH3, DoQ, Bootstrap, Router |
| `internal/geo` | Länder-Datenbank DB-IP: Laden, Aktualisieren, Nachschlagen |
| `internal/lists` | Download und Aktualisierung der Listen, Katalog |
| `internal/cache` | Antwort-Cache |
| `internal/querylog`, `internal/stats` | Abfrageprotokoll und Statistik |
| `internal/store` | SQLite |
| `internal/api` | HTTP-API, Anmeldung, Core-Modus |
| `internal/app` | Zusammenbau, Ereignisse an Core, Demo-Modus |
| `internal/demo` | Beispieldaten und Abfragen der Demo, Ersatz für alles, was nach außen ginge |
| `internal/netguard` | das eine Tor für alle Verbindungen, Listener und Namensauflösungen (in der Demo zu) |
| `web/` | eigene Oberfläche ohne externe Abhängigkeiten |

Das Image baut GitHub Actions (`.github/workflows/image.yml`) für `linux/amd64` und `linux/arm64`; ein Tag
`v1.2.3` setzt die Version, die Core prüft, und das Image-Tag `latest`.
