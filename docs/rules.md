# Regeln, Zonen und bedingte Weiterleitung

Nachschlagen zu PK95 DNS. Die technische Beschreibung des Abfrageablaufs steht in [`design.md`](design.md),
die API in [`api.md`](api.md).

## Regeln

Gilt für Blocklisten und eigene Regeln:

| Zeile | Wirkung |
|---|---|
| `\|\|example.org^` | sperrt `example.org` und alle Subdomains |
| `example.org`, `\|example.org^` | sperrt genau `example.org` |
| `*.example.org` | sperrt alle Subdomains, nicht die Domain selbst |
| `@@\|\|example.org^` | erlaubt (hebt Sperren auf) |
| `/^ads[0-9]+\./` | regulärer Ausdruck (RE2), höchstens 1000 pro Liste |
| `\|\|ads*.example.org^` | `*` als Platzhalter |
| `0.0.0.0 a.example b.example` | Hosts-Format: sperrt genau diese Namen |
| `192.0.2.5 nas.example.com` | Hosts-Format mit Adresse: antwortet mit dieser Adresse |
| `…$important` | gewinnt gegen Erlaubnisregeln |
| `…$dnstype=AAAA\|HTTPS` | nur für diese Abfragetypen (`~TYPE` schließt aus) |
| `! …`, `# …` | Kommentar |

Reihenfolge: eigene `$important`-Sperren, eigene Erlaubnisse, SafeSearch, eigene Sperren, gesperrte Dienste,
`$important` aus Listen, Erlaubnisse aus Listen, Sperren aus Listen. Danach greift, falls eingeschaltet, die
Ländersperre auf die Antwort des Upstreams. Andere `$`-Optionen und Cosmetic-Regeln (`##`) sind ungültig und
werden ignoriert. *Eigene Regeln → Domain prüfen* (`/api/check`) zeigt, welche Regel greift.

Gesperrte Anfragen bekommen standardmäßig `0.0.0.0` bzw. `::`. Alternativ: `NXDOMAIN`, `REFUSED` oder eine
eigene Adresse (*Einstellungen → Antwort bei Blockierung*).

Blocklisten werden alle 24 Stunden mit bedingtem Abruf (`ETag`) aktualisiert; scheitert ein Abruf, bleibt die
letzte gute Fassung aktiv. Erlaubnislisten heben Einträge der Blocklisten auf.

**Nicht enthalten (anders als AdGuard Home):** eigener DHCP-Server, DNS-over-HTTPS/TLS als Server für die
Clients, Cosmetic-Regeln und `$dnsrewrite`/`$client`-Optionen, mehrere Benutzer.

## Eigene DNS-Zonen und -Einträge

PK95 DNS beantwortet eigene Einträge vom Typ A, AAAA, CNAME, MX, TXT, SRV und PTR selbst, vor Blocklisten,
Cache und Upstreams, auch bei pausiertem Schutz. Platzhalter wie `*.muster.example` sind möglich.

- **Zone** (etwa `muster.example` oder `2.0.192.in-addr.arpa`): PK95 DNS antwortet autoritativ mit SOA, NS und
  NXDOMAIN; nichts aus der Zone geht an die Upstreams.
- **Einzeleintrag** (ohne Zone): beantwortet genau seinen Namen und Typ. Andere Typen dieses Namens (etwa MX)
  und alle anderen Namen gehen an die Upstreams; nur die zweite Adressfamilie (IPv6 neben einer lokalen IPv4)
  bleibt leer.
- A/AAAA-Einträge legen auf Wunsch die Rückwärtsauflösung (PTR) mit an.
- Die lokalen Einträge aus Version 1.0 werden beim Update übernommen (gleiche ids, `/api/rewrites` bleibt nutzbar).

## Bedingte Weiterleitung

Eine bedingte Weiterleitung schickt eine Domain mit allen Unternamen an einen eigenen Server, etwa
`fritz.box` an den Router oder die AD-Domäne `ad.muster.example` an den Domain Controller (in Core:
*Einstellungen → Weiterleitung nach Domain*, eigenständig: *Einstellungen → Bedingte Weiterleitung*).

Treffen eigene Daten und eine Weiterleitung auf einen Namen zu, **gewinnt das Spezifischere**:

| Name | Eigene Daten | Weiterleitung | Antwort kommt von |
|---|---|---|---|
| `pc1.ad.muster.example` | Platzhalter `*.muster.example` | `ad.muster.example` | Weiterleitung (tiefer als `muster.example`) |
| `gibtsnicht.ad.muster.example` | Zone `muster.example` (würde NXDOMAIN sagen) | `ad.muster.example` | Weiterleitung: die Zone delegiert diesen Teil |
| `dc.ad.muster.example` | Eintrag genau `dc.ad.muster.example` | `ad.muster.example` | eigenem Eintrag (bewusst gesetzt) |
| `pc1.gast.fritz.box` | Platzhalter `*.gast.fritz.box` | `fritz.box` | eigenem Eintrag (tiefer als `fritz.box`) |
| `pc1.ad.muster.example` | Platzhalter `*.ad.muster.example` | `ad.muster.example` | eigenem Eintrag (gleich tief) |
| `nas.fritz.box` | – | `fritz.box` | Weiterleitung |

Ein Eintrag für genau den gefragten Namen geht also immer vor. Ein Platzhalter zählt mit seiner Basis
(`*.muster.example` → `muster.example`), eine Zone mit ihrem Namen. Das gilt auch für Ziele von eigenen CNAMEs.
