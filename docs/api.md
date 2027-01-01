# PK95 DNS – HTTP API

One JSON API serves both the built-in web UI (standalone mode) and the PK95 Core module
(Core mode, app protocol v1, see `PK95Core/docs/app-protocol.md`). Default listen address
`0.0.0.0:8053` (`PK95DNS_LISTEN`).

## Conventions

- Request and response bodies are JSON (`Content-Type: application/json`).
- Timestamps are Unix **milliseconds** (integers). `0` means "never/none".
- IDs are integers.
- Errors: `{"error": "German message"}` with a fitting status. Validation errors are
  `422 {"error": "Bitte Eingaben prüfen.", "fields": {"<field>": "German message"}}`. Field
  names are the JSON keys of the request body; for array items `upstreams.2`, for nested
  objects `safesearch.google`.
- `401 {"error": …}` without valid authentication, `404` for unknown ids, `413` for bodies over 2 MiB.
- Writing requests (`POST`, `PUT`, `DELETE`) must carry `Content-Type: application/json`, otherwise `415`
  (CSRF guard for the cookie session; Core always sends it, also on DELETE).

## Authentication

**Core mode** (`PK95_CORE_MODE=1`): every `/api/*` and `/core/*` route except `GET /core/health`
requires `Authorization: Bearer <PK95_CORE_TOKEN>` (constant-time comparison, tokens shorter
than 32 chars never match). The login routes and the web UI are off: `/api/login` answers
`401 {"error": "PK95 DNS wird über PK95 Core verwaltet"}`, `/` serves a short HTML note.

**Standalone mode**: session cookie `pk95dns_session` (HttpOnly, SameSite=Strict, Secure when the
request came over TLS or with `X-Forwarded-Proto: https`). With `remember` („Angemeldet bleiben“) the session
lasts 30 days, cookie with `Max-Age` and the same expiry on the server. Without it the cookie has no `Max-Age`
(it ends with the browser) and the server ends the session after 2 hours without a request (sliding, like
Core's `SESSION_LIFETIME` of 120 minutes). Sessions are stored in the database `pk95dns.db` in the data
volume (mode 0600) as the SHA-256 of the cookie, never the cookie itself, so they survive a restart of the
container (the nightly auto-update); expired ones are deleted hourly. On first start the account `admin` gets a random password,
written to `<data dir>/initial-admin-password` (0600); the log names the file, never the password. The file is removed after
the first password change.

| Route | Body | Answer |
|---|---|---|
| `POST /api/login` | `{"username","password","remember"}` (`remember` optional, boolean) | `200 {"username"}` + cookie; `401` wrong; `429` after 5 failures per client in 15 min (client = IPv4 address or IPv6 /64 of the direct peer, or behind a proxy in `PK95_TRUSTED_PROXIES` the last `X-Forwarded-For` entry that is not such a proxy; attempts in flight count, so parallel requests cannot exceed the limit) |
| `POST /api/logout` | – | `204` |
| `GET /api/me` | – | `200 {"username","core_mode":false}` or `401` |
| `POST /api/password` | `{"current","new"}` | `204`; `422` fields `current` (wrong) / `new` (min. 12 chars) |

**CSRF:** every state-changing request made with the session cookie (`POST`, `PUT`, `PATCH`, `DELETE`,
`/api/logout` included) must carry the session's CSRF token, as header `X-CSRF-Token` or, for form posts,
as field `csrf_token`; otherwise `403 {"error": …}`. The token is derived from the session (HMAC-SHA256) and
compared in constant time; the web UI reads it from `<meta name="csrf-token">`. Requests with Core's
Bearer token are not affected.

**Web UI** (standalone only; in Core mode these routes answer `404`, `/` the note above):

| Route | Answer |
|---|---|
| `GET /`, `/log`, `/lists`, `/rules`, `/records`, `/services`, `/countries`, `/clients`, `/settings` | HTML page, rendered on the server from this API (called in-process with the session); `303 /login` without session |
| `GET /login` | login form with its own CSRF token (cookie `pk95dns_login`, path `/login`); `303 /` when signed in |
| `POST /login` | form `username`, `password`, `remember` (`1` = 30 days), `csrf_token`: `303 /` + session cookie; `401` wrong; `403` stale form; `429` lockout page (shared with `/api/login`) |
| `POST /logout` | form `csrf_token`: `303 /login`; `419` page „Formular abgelaufen“ without a valid token |
| `GET /account` | page „Passkeys“ (list, add, remove); says why when passkeys are off; `303 /login` without session |
| `GET /ui/*` | the PK95 Design package (`pk95-ui.css` with `tokens.css`, `components.css`, `fonts.css`; `pk95-ui.js`, `theme.js`, icons, the DNS logo and drawing) |
| `GET /static/dns.js`, `/static/dns.css`, `/static/pages/<page>.js` | what only PK95 DNS does: actions through this API, live refresh of the page part, passkeys (plain JS) |

Files under `/ui/` and `/static/` carry an ETag; the pages link them with `?v=<version>`, which is cached for a
week, so an update never shows old styles. HTML pages are sent with `Cache-Control: no-store` and a CSP without
inline scripts or `eval`. A browser asking for an address that does not exist gets the error page `404` (German,
PK95 Design); `/api/*` and `/core/*` keep answering JSON. Password fields are write-only: no page or API answer
contains a password, token or other secret, not even masked.

**Passkeys** (standalone only, 1.6.0; UI kit contract of PK95 Core 1.38.0). WebAuthn with
`go-webauthn/webauthn`: relying party id = host of `PK95_UI_URL`, origin = its origin, name `PK95 DNS`;
discoverable credentials (`residentKey: required`), `userVerification: preferred`, `attestation: none`, ES256
and the other usual algorithms. The server checks origin, rp id, challenge, signature and the sign counter
(a counter that does not rise is refused, unless both are 0). `PK95_UI_URL` must be `https://<name>`;
`http://localhost` and `http://*.localhost` are allowed for development (browsers treat them as secure),
IP addresses never (WebAuthn forbids them). Without a usable `PK95_UI_URL` every route below answers
`404 {"error": "Passkeys sind hier nicht eingerichtet: …"}` (the text names the reason), the login page shows
no passkey button and `/account` shows the reason. In Core mode the routes do not exist.

Challenges are kept on the server, bound to the login cookie (`pk95dns_login`) or the session, valid for
5 minutes and usable once. Options are answered as `{"options": {…}}` in the WebAuthn JSON form
(`PublicKeyCredential.parse…OptionsFromJSON`), `timeout` 120000. Errors are `{"error": "…"}` in German.
Keys, challenges and credentials are never logged.

| Route | Body | Answer |
|---|---|---|
| `GET /login/passkey/options` | – | `200 {"options"}`: `rpId`, `challenge`, `allowCredentials: []`, `userVerification` |
| `POST /login/passkey` | `{"credential": <assertion JSON>, "remember": bool}`, header `X-CSRF-Token` = token of the login form | `200 {"redirect": "/"}` + session cookie (30 days with `remember`, else browser session); `422` unknown, deleted or invalid passkey, wrong origin or rp id, expired or reused challenge, counter not risen; `403` without the login form's token; `429` lockout (shared with the password login, failures count) |
| `GET /account/passkeys` | – | `200 [{"id","name","authenticator","created_at","last_used_at"}]`, newest first; times in Unix seconds, `last_used_at` `0` = never; `authenticator` = name of the AAGUID (list of laravel/passkeys, as Core) or `""` |
| `GET /account/passkeys/options` | – | `200 {"options"}` for `navigator.credentials.create` (existing passkeys in `excludeCredentials`); `423` without a recent password confirmation |
| `POST /account/passkeys` | `{"name": "1–60 characters", "credential": <attestation JSON>}` | `201` with the new item; `422` name, invalid or expired, already registered; `423` |
| `DELETE /account/passkeys/{id}` | – | `204`; `404` unknown id; `423` |
| `POST /account/confirm` | `{"password"}` | `204`; `422 {"error": "Das Passwort ist falsch."}`; `429` after 5 failures in 15 min |

`/account/*` needs the session (`401` without) and its CSRF token in `X-CSRF-Token` on every method (`403`).
Adding and removing need a password confirmed in the last 15 minutes (`423 {"error": "Bitte bestätige zuerst
dein Passwort."}`): a password login counts, a passkey login does not; `POST /account/confirm` sets it. The
password stays valid next to the passkeys.

## Demo mode

With `PK95_DEMO=1` (standalone only; ignored in Core mode) the API serves the sample data of PK95 Core's
demo from a fresh temporary store. **The demo is read-only:** every request other than `GET`, `HEAD` and
`OPTIONS` answers `403 {"error": "In der Demo nicht möglich."}`, whatever the route, except the ones listed in
`demoWrites` (`internal/api/api.go`):

| Allowed writing route | Why it changes nothing |
|---|---|
| `POST /login`, `POST /logout`, `POST /api/login`, `POST /api/logout` | only the visitor's own session |
| `POST /api/upstreams/test` | stores nothing; the answer is made up, nothing is sent |

Signed-out requests still answer `401`, and a request without its CSRF token or JSON content type `403`/`415`
as usual. The reading routes work as described here, with these differences:

| Route | In the demo |
|---|---|
| `GET /account/passkeys` | `200 []` (also without `PK95_UI_URL`) |
| `GET /account/passkeys/options`, `GET /login/passkey/options` | `403` as above (the login page shows no passkey button) |
| `GET /api/lists` | the automatic update downloads nothing; it sets a slightly changed `rule_count` and `updated_at` |
| `POST /api/upstreams/test` | `200` as usual: invalid addresses fail as usual, valid ones answer `ok: true` after 7–24 ms; nothing is sent |
| `GET /api/status` | `dns` is the listener of the sample server (`0.0.0.0:53`, no port is bound); `cache` and `upstreams` come from the sample numbers plus the demo's traffic |
| `GET /api/geo` | `available: true`, `db_date` the first of the month; countries come from the sample data, not from a DB-IP file |

The login is `demo` / `pk95-demo-2026`; there is no `initial-admin-password`. The login lockout applies as
usual. Pages show the demo banner and the login page the demo login (`PK95:DEMO` blocks); the login offers no passkey.

## Core protocol routes

- `GET /core/health` → `200 {"ok":true,"version"}` when the database answers (also when port 53
  could not be bound – that shows up in `/api/status` and as event `dns.listen_failed`).
- `GET /core/manifest` → manifest, see `docs/design.md`.
- `POST /core/backup/prepare` → `204` after `PRAGMA wal_checkpoint(TRUNCATE)`.

## Status and protection

### `GET /api/status`

```json
{
  "version": "1.1.0",
  "core_mode": true,
  "started_at": 1762700000000,
  "dns": { "listen": "0.0.0.0:53", "udp": true, "tcp": true, "error": "" },
  "protection": { "enabled": true, "paused_until": 0 },
  "rules": { "lists": 3, "list_rules": 152340, "custom_rules": 12, "rewrites": 4, "zones": 1, "records": 14, "services": 2 },
  "cache": { "enabled": true, "entries": 1840, "hits": 9120, "misses": 4410 },
  "upstreams": [
    { "address": "https://dns.quad9.net/dns-query", "ok": true, "avg_ms": 18.4, "queries": 3010, "failures": 2, "last_error": "" }
  ]
}
```

`rules.zones`/`rules.records`: enabled zones and records; `rules.rewrites` (deprecated) = enabled A/AAAA/CNAME records.
`dns.error` is a German message when binding failed (e.g. "Port 53 ist belegt: …"); the server retries every 30 s.
`protection.paused_until` > 0: blocking is paused until then. `enabled: false` with `paused_until: 0`: off until switched on.

### `POST /api/protection`

Body `{"enabled": false, "minutes": 10}` pauses for 10 minutes; `minutes: 0` (or missing) switches off until
switched on again. `{"enabled": true}` switches on. Answer: the `protection` object from `/api/status`.

## Statistics

### `GET /api/stats?hours=24`

`hours`: `24`, `168` (7 days) or `720` (30 days); other values → 24. Series: hourly for 24 and 168, daily for 720.
Daily points are **local days** of the app's time zone (`TZ`, PK95 Core passes its display time zone): each `t` is
a local midnight, so a day has 23 or 25 hours around a daylight saving change. `t` stays UTC milliseconds; the
30-day window is the last 30 local days including today. Statistics are stored per UTC hour, so in a zone with a
half-hour offset a day starts with the first full hour after local midnight.

```json
{
  "hours": 24,
  "granularity": "hour",
  "totals": { "queries": 13530, "blocked": 2104, "blocked_pct": 15.6, "cached": 9120, "safesearch": 12, "services": 40, "local": 85, "avg_ms": 6.2 },
  "series": [ { "t": 1762696800000, "queries": 610, "blocked": 92, "cached": 401 } ],
  "top_domains": [ { "name": "example.org", "count": 812 } ],
  "top_blocked": [ { "name": "ads.example.net", "count": 330 } ],
  "top_clients": [ { "ip": "192.168.1.20", "name": "Laptop", "count": 4210, "blocked": 600 } ],
  "top_upstreams": [ { "address": "https://dns.quad9.net/dns-query", "count": 3010, "avg_ms": 18.4 } ]
}
```

`blocked` counts statuses `blocked`, `blocked_service` and `blocked_country`. `country_blocked` (1.2.0) counts
answers fully blocked by country. `top_countries` (1.2.0, at most 20, most answers first):
`[{"code": "DE", "count": 8123, "blocked": 0, "removed": 0}]` – `count` answers with at least one public address in
the country, `blocked` of those fully blocked, `removed` addresses removed from otherwise allowed answers. Hours
stored by older versions count 0. `DELETE /api/stats` also clears the country numbers. `local` (new in 1.1.4, additive) counts answers with
status `rewrite`: own zones and records (including their NXDOMAIN/NODATA) and hosts rules with an address; SafeSearch
answers have their own status and are only in `safesearch`. Hours stored by older versions count 0. `cached` counts answers from the cache that were not
blocked (a cache hit can still be blocked by the CNAME check), in `totals` and per point; per point
`cached ≤ queries − blocked`, so a bar splits into blocked, cached and forwarded. `series[].cached` is new in 1.1.3;
clients that do not know it can ignore it, hours recorded by older versions are capped to fit. `totals.cached` is the
sum of the points. Top lists have at most 20 entries. `name` of a client
is the configured client name, else its reverse-DNS host name, else `""`.

**Allowed | blocked lists (1.4.0, additive, at most 20 each, same `hours` windows).** "Blocked" means status
`blocked`, `blocked_service` or `blocked_country` (as `totals.blocked`); "allowed" is every other status (as
`totals.queries − totals.blocked`).
- `top_allowed`: `[{"name","count"}]` – names by allowed queries. Counted per hour from 1.4.0 on (hours of older
  versions contribute nothing); stored like `top_blocked` (the 100 biggest names per hour), so both lists are equally
  exact – exact unless a name falls out of an hour's top 100.
- `top_clients_allowed`: `[{"ip","name","count","blocked"}]` sorted by allowed queries (`count − blocked`), only
  clients with allowed > 0; `top_clients_blocked`: same shape sorted by `blocked`, only `blocked > 0`. `count` is the
  total as in `top_clients`. Computed from all clients of the period (stored top 100 per hour), not from the 20 listed.
- `top_countries_allowed`: `[{"code","count","list_blocked","blocked","removed"}]` sorted by allowed answers
  `count − blocked` (`count` includes the answers the country filter then blocked completely), only those > 0 – a
  country whose answers were all blocked appears only in the blocked list;
  `top_countries_blocked`: same shape sorted by `list_blocked + blocked`, only those > 0. From all countries (stored
  completely per hour).
- Empty lists are `[]`.

### `DELETE /api/stats` → `204` (resets all statistics)

## Query log

### `GET /api/querylog?limit=50&before=0&search=&client=&status=all`

- `limit` 1–500 (default 50); `before`: only entries with `id < before` (paging, newest first).
- `search`: substring of the domain (case-insensitive). `client`: exact IP or client name.
- `status`: `all`, `blocked` (`blocked`, `blocked_service`, `blocked_country`), `country` (`blocked_country`),
  `allowed` (`ok`, `allowed`), `rewritten` (`rewrite`, `safesearch`), `failed` (`error`, `refused`).

```json
{
  "items": [
    {
      "id": 99812, "ts": 1762700012345,
      "client_ip": "192.168.1.20", "client_name": "Laptop",
      "name": "ads.example.net", "qtype": "A",
      "status": "blocked", "reason": "list", "rule": "||ads.example.net^",
      "list_id": 1, "list_name": "AdGuard DNS filter", "service": "",
      "upstream": "", "rcode": "NOERROR", "answer": "0.0.0.0",
      "elapsed_ms": 0.12, "cached": false, "country": ""
    }
  ],
  "next_before": 99762
}
```

Status vocabulary (also used by `/api/check`):

| status | meaning |
|---|---|
| `ok` | forwarded to an upstream (or answered from cache: `cached: true`) |
| `allowed` | an allow rule (`@@…` or allow list) matched, then forwarded |
| `blocked` | block rule (custom rules or a block list) |
| `blocked_service` | a blocked service (`service` = service id) |
| `blocked_country` | every address of the upstream/cache answer is in a blocked country (`country` = that country), answered like a normal block |
| `safesearch` | rewritten to the SafeSearch host |
| `rewrite` | own DNS record or zone answer (reason `record`/`zone`, also NXDOMAIN/NODATA of a zone, REFUSED for AXFR/IXFR and SERVFAIL for a local CNAME loop), or a hosts rule with an address (`rule`) |
| `refused` | client not allowed, ANY refused, or rate limit |
| `error` | all upstreams failed (SERVFAIL) |

`reason`: `list`, `custom`, `service`, `country`, `safesearch`, `record` (single record), `zone` (authoritative zone, also its NXDOMAIN/NODATA), `access`, `any`, `ratelimit`, `upstream`, `""`.
`country` (1.2.0): ISO-3166 alpha-2 code (upper case, or `EU`/`AP`) of the first public address in the answer that
was returned, or of the blocked country for `blocked_country`; `""` for answers without public addresses, own zones and
records, rewrites and without a country database. Status filter `country` = `blocked_country`; `blocked` includes it.
`answer`: short text, comma separated: addresses bare, other types with their type (`"93.184.216.34, 2606:2800::1"`,
`"CNAME forcesafesearch.google.com"`, `"MX 10 mx.home.lan"`, `"SRV 0 5 389 ldap.home.lan"`, `"PTR nas.home.lan"`,
`"TXT \"v=spf1 mx -all\""` – TXT strings joined, quoted and cut after 60 characters with `…`; `""`), at most 200 bytes.
`next_before`: id for the next page, `0` when there is none.

### `DELETE /api/querylog` → `204`

## Block and allow lists

List object:

```json
{ "id": 1, "name": "AdGuard DNS filter", "url": "https://…/filter_1.txt", "kind": "block",
  "enabled": true, "rule_count": 61234, "updated_at": 1762690000000, "last_error": "", "updating": false }
```

| Route | Body | Answer |
|---|---|---|
| `GET /api/lists` | – | `200 [list…]` ordered by kind, then name |
| `GET /api/lists/catalog` | – | `200 [{"name","url","kind","description"}]` well-known lists to pick from |
| `POST /api/lists` | `{"name","url","kind","enabled"}` | `201 list` (enabled lists are downloaded right away, async) |
| `PUT /api/lists/{id}` | same | `200 list` (URL change or enable → download) |
| `DELETE /api/lists/{id}` | – | `204` |
| `POST /api/lists/refresh` | – | `202 {"ok":true}` downloads all enabled lists now (async; poll `GET /api/lists`, field `updating`) |
| `POST /api/lists/{id}/refresh` | – | `202 {"ok":true}` |

Validation: `name` 1–80 chars; `url` `http(s)://…` max 2000 chars and unique; `kind` `block`|`allow`.
Downloads: max 64 MiB, timeout 60 s, conditional GET (`ETag`/`Last-Modified`); the last good copy stays
in use when a download fails (`last_error`). At most 5 redirects, and never from `https://` to `http://`
(`last_error` „Download fehlgeschlagen: … Weiterleitung von https auf http abgelehnt“). `http://` lists are
still accepted but are not integrity protected: their hosts lines with a non-null address
(`192.168.1.5 nas.lan`) block the name instead of rewriting it; only `https://` lists can rewrite. UIs
should recommend `https://`. Changing the `url` while a download runs downloads the new address
afterwards; the result of the old one is dropped.

## Custom rules

`GET /api/rules` and `PUT /api/rules` with `{"text": "…"}` (max 1 MiB) both answer:

```json
{ "text": "||ads.example.com^\n@@||good.example.com^", "rule_count": 2,
  "invalid": [ { "line": 7, "text": "||bad$foo", "error": "Unbekannte Option: foo" } ] }
```

Invalid lines are saved but ignored. `POST /api/rules/quick` `{"domain": "x.example.com", "action": "block"|"allow"|"remove"}`
adds `||domain^` or `@@||domain^` (removing the opposite and duplicates for exactly that domain) or removes both;
answers like `GET /api/rules`. `422 fields.domain` for an invalid domain.

Rule syntax: see `docs/design.md` → Filtering.

### `GET /api/check?name=ads.example.net&type=A&client=192.168.1.20`

Runs the filter pipeline without asking an upstream. `type` default `A`, `client` optional (IP).

```json
{ "name": "ads.example.net", "type": "A", "client_ip": "192.168.1.20", "client_name": "Laptop",
  "status": "blocked", "reason": "list", "rule": "||example.net^", "list_id": 1, "list_name": "AdGuard DNS filter",
  "service": "", "answer": "0.0.0.0" }
```

`status` is `ok` when nothing matched. `422 fields.name` for an invalid domain.

## DNS zones and records

PK95 DNS answers its own records before filtering, cache and upstreams – also while protection is paused,
and never blocked by lists. There are two kinds (docs/design.md → Local zones and records):

- **Zones** (authoritative): for names inside an enabled zone PK95 DNS alone answers (AA bit, SOA/NS, NXDOMAIN
  or NODATA with SOA); nothing of the zone goes to an upstream.
- **Single records** (no zone): answered before the upstream without AA bit; other names, and other types of the same
  name (MX, TXT, …), still go upstream. Exception: a name with an A or AAAA single record answers the other address
  family and HTTPS (type 65) with an empty NOERROR (no SOA), so clients never get a public IPv6 next to a local
  IPv4, nor the public address from the hints of an upstream HTTPS record.

### Zones

```json
{ "id": 1, "name": "home.lan", "ttl": 300, "primary_ns": "ns.home.lan", "enabled": true,
  "serial": 2026110902, "record_count": 12, "created_at": 1762690000000 }
```

| Route | Body | Answer |
|---|---|---|
| `GET /api/zones` | – | `200 [zone…]` ordered by name |
| `POST /api/zones` | `{"name","ttl","primary_ns","enabled"}` | `201 zone`. Existing records inside the zone (single records and those of a parent zone) move into it; `422 fields.name` when a CNAME record has the zone name. |
| `PUT /api/zones/{id}` | same | `200 zone` (renaming moves nothing: `422 fields.name` while the zone has records; an empty zone that is renamed takes over the records below its new name like a new zone) |
| `DELETE /api/zones/{id}` | – | `204`, removes the zone **and its records** |

- `name`: domain without wildcard, lowercase (normalised), also reverse zones like `168.192.in-addr.arpa`; unique.
  Nested zones are allowed (the longest matching zone owns a name).
- `ttl`: 0–604800, default 300 – TTL of SOA/NS and the negative-answer TTL (SOA minimum).
- `primary_ns`: host name for SOA MNAME and the NS record, default `ns.<zone>`.
- `serial`, `record_count` are read-only. The serial (YYYYMMDDnn) increases with every change of the zone or its records.
- SOA: `<primary_ns> hostmaster.<zone> <serial> 3600 600 604800 <ttl>`; NS at the apex: `<primary_ns>`.

### Records

```json
{ "id": 7, "zone_id": 1, "name": "mail.home.lan", "type": "MX", "value": "mx.home.lan",
  "ttl": 300, "priority": 10, "weight": 0, "port": 0, "ptr": false, "enabled": true,
  "managed_by": "", "created_at": 1762690000000 }
```

| Route | Body | Answer |
|---|---|---|
| `GET /api/records?zone_id=&type=&name=&q=` | – | `200 [record…]` ordered by name, type, priority, value. `zone_id=0` = single records only; `name` exact; `q` substring of name or value |
| `POST /api/records` | record without `id`, `zone_id`, `created_at` | `201 record` |
| `PUT /api/records/{id}` | same | `200 record` |
| `DELETE /api/records/{id}` | – | `204` |

- `zone_id` is derived from `name` (longest matching zone, 0 = single record) and ignored in request bodies.
- `name`: full host name (lowercase, no trailing dot) or `*.<name>` wildcard (types A, AAAA, CNAME, TXT, MX).
  Inside a zone the apex is the zone name itself.
- `type` and `value`:

| type | value | extra fields |
|---|---|---|
| `A` | IPv4 address | `ptr` |
| `AAAA` | IPv6 address | `ptr` |
| `CNAME` | host name | – |
| `MX` | host name of the mail server | `priority` 0–65535 |
| `TXT` | text, 1–4000 printable chars (split into 255-byte strings in the answer) | – |
| `SRV` | target host name; `name` like `_ldap._tcp.home.lan` | `priority`, `weight`, `port` 0–65535 (`port` ≥ 1) |
| `PTR` | host name; `name` must be a reverse name (`…in-addr.arpa` / `…ip6.arpa`) | – |

- `ttl` 0–604800, default 300. Fields that do not belong to the type are stored as 0/false.
- `ptr: true` on A/AAAA: PK95 DNS also answers the reverse lookup of the address with the record's name (an
  explicit PTR record for the same reverse name wins).
- `managed_by`: `""` or `"core"` (records PK95 Core created for deployed apps; shown as such in the UIs).
- Validation (`422 fields.<key>`, German): CNAME not next to any other record of the same name and not at a zone
  apex; no other type next to an existing CNAME; host name targets (CNAME/MX/SRV/PTR) must be host names, not IP
  addresses; no exact duplicate (same name, type, value, priority, weight, port); at most 50 000 records.

### Compatibility: `/api/rewrites` (deprecated)

The local records of version 1.0 became records with the **same ids** (IP → A/AAAA, host name → CNAME, TTL 60).
`/api/rewrites` keeps working as a view on all A, AAAA and CNAME records:

```json
{ "id": 3, "domain": "nas.home.lan", "answer": "192.168.1.10", "enabled": true, "created_at": 1762690000000 }
```

`GET /api/rewrites` → `200 [rewrite…]` (ordered by domain); `POST` → `201` (creates an A/AAAA/CNAME record with
TTL 60, type from `answer`); `PUT /api/rewrites/{id}` → `200` (name, value, enabled; type follows the answer);
`DELETE` → `204`. Ids of records of other types → `404`. Validation errors keep the field names `domain`/`answer`.

## Countries (1.2.0)

PK95 DNS looks up the country of the A/AAAA addresses in upstream and cache answers (after the CNAME chain) in the
**DB-IP Country Lite** database (CC BY 4.0, „IP-Geolocation by DB-IP (https://db-ip.com)“), downloaded monthly into
`<data>/geoip/` like PK95 Proxy (a failed download is retried after 6 hours; `PK95DNS_GEOIP=off` disables it).
Private, loopback, link-local, CGNAT and documentation addresses, own zones and records have no country. Without a
database there are no countries and nothing is blocked – never an error.

**Caveat:** the country is where the *answering server* is. With CDNs and anycast this is often a nearby node, not
the home country of the company behind the name.

### `GET /api/geo`, `PUT /api/geo`

```json
{ "mode": "block", "countries": ["CN", "RU"], "resolve_blocked": true, "available": true, "db_date": "2026-11-01",
  "attribution": "IP-Geolocation by DB-IP (https://db-ip.com)" }
```

`PUT` takes `{"mode", "countries", "resolve_blocked"}` (each optional; missing keys stay) and answers the same shape.
- `resolve_blocked` (1.3.0, default `true`): look up in the background which country the names point to that lists,
  custom rules or services blocked (see below). The upstream then also sees the blocked names; no connection to the
  blocked server is ever made. Off: those queries count as `unknown_blocked`. `422 fields.resolve_blocked` for a
  non-boolean.
- `mode`: `off` (default), `block` (block the listed countries), `allow` (allow only the listed countries).
- `countries`: at most 250 known codes; trimmed, upper-cased, duplicates removed. `allow` needs at least one.
- Errors: `422 fields.mode`, `fields.countries` (not a list, too many, `allow` without countries), `fields.countries.N`.
- `available`/`db_date`: a database is loaded / its build date (`""` without).

Blocking applies when protection is on and the client's filtering is on, after the list and service checks, to the
final upstream or cache answer: allow rules (`@@`, allow lists), own zones and records, rewrites and SafeSearch always
win. A/AAAA records of blocked countries are removed; with no address left the query gets the normal blocked answer
of the blocking mode with status `blocked_country`, otherwise the remaining addresses are answered (status `ok`) and the
removed ones are counted. Addresses without a country (private, unknown) are never removed. `GET /api/check` does not
ask upstreams, so it never reports `blocked_country`.

### `GET /api/countries?hours=24`

All countries of the period (`hours` like `/api/stats`), most answers first:

```json
{ "hours": 24, "countries": [ { "code": "DE", "count": 8123, "blocked": 0, "removed": 0, "clients": 3 } ],
  "unknown": 123 }
```

`clients`: distinct clients with answers in the country. `unknown`: answers with public addresses of which none has a
country in the database.

**Blocked names (1.3.0):** every country entry (here and in `top_countries`) also has `"list_blocked": n` – queries
blocked by lists, custom rules or services (A/AAAA/HTTPS) whose name points to the country. `count`, `blocked`
(country filter) and `removed` keep their meaning. Both lists sort by `count + list_blocked`, so a country can appear
with `count: 0` when everything there was blocked. `unknown_blocked` (here and in `/api/stats` `totals`) counts the
list-blocked queries without a known country (resolve_blocked off, no database, no public address, queue full);
`totals.list_blocked_known` the ones with one. A blocked query is answered at once; its name is looked up in the
background through the normal upstreams (and the answer cache) – at most 10 names per second, each name at most once
a day (24 h cache, also for "no country"), a queue of 1000 names (more count as unknown) – and counted in the hour of
the query. These lookups are never client queries: no query log entry, no client statistics. The query log gets the
`country` of a blocked entry only when the name's country was already known when it was written.

## Blocked services

`GET /api/services` →

```json
{ "services": [ { "id": "tiktok", "name": "TikTok", "group": "social" } ], "blocked": ["tiktok"],
  "lists": { "porn": { "rules": 310179, "updated_at": 1762690000000, "last_error": "" } } }
```

Groups: `social`, `messenger`, `video`, `music`, `gaming`, `shopping`, `ai`, `other`.
`group`: `adult`, `social`, `messenger`, `dating`, `video`, `music`, `gaming`, `shopping`, `ai`, `work`, `other`; clients show an
unknown one under "Sonstige". `porn`, `gambling` and `bypass` (VPN, proxies, other DNS servers) block by a maintained list,
downloaded while the service is blocked for the network or for a client and updated like the block lists. `lists` has the state of the lists in use (`rules` 0 = not loaded yet: only
the best known sites are blocked).

`PUT /api/services` `{"blocked": ["tiktok"]}` → same shape. Unknown ids → `422 fields.blocked`.

## Clients

Client object:

```json
{ "id": 2, "name": "Kinder-Tablet", "ids": ["192.168.1.40", "192.168.50.0/24"],
  "use_global_settings": false, "filtering_enabled": true,
  "safesearch": { "enabled": true, "google": true, "bing": true, "duckduckgo": true, "youtube": true, "yandex": true, "pixabay": true },
  "use_global_services": false, "blocked_services": ["tiktok"], "created_at": 1762690000000 }
```

- `GET /api/clients` → `{"clients": [client…], "recent": [{"ip","hostname","client_id","name","queries","blocked","last_seen"}]}`
  `recent`: clients seen in the last 24 h (from statistics), most queries first, max 100. `hostname` via reverse DNS (cached), `client_id` 0 if not configured.
- `POST /api/clients` → `201`, `PUT /api/clients/{id}` → `200`, `DELETE /api/clients/{id}` → `204`.
- Validation: `name` 1–80 chars and unique; `ids` 1–50 entries, each an IP or CIDR, not used by another client.
- The most specific matching id wins (single IP before the narrowest CIDR).
- `use_global_settings: true`: `filtering_enabled` and `safesearch` come from the global settings.
  `use_global_services: true`: the globally blocked services apply.

## Settings

`GET /api/settings` → the full object. `PUT /api/settings` takes **any subset** of the keys and answers the full
object (`422` on invalid values, nothing is saved then). `blocked_services` and `protection_*` are not part of it
(own routes).

```json
{
  "upstreams": ["https://dns.quad9.net/dns-query", "https://cloudflare-dns.com/dns-query"],
  "fallback": ["https://9.9.9.9/dns-query", "https://1.1.1.1/dns-query"],
  "bootstrap": ["9.9.9.9", "1.1.1.1"],
  "encrypted_only": true,
  "upstream_mode": "load_balance",
  "upstream_timeout_ms": 4000,
  "conditional": [ { "domain": "fritz.box", "upstream": "192.168.178.1" } ],
  "private_ptr": true,
  "private_upstreams": ["192.168.178.1"],
  "cache_enabled": true, "cache_size": 10000, "cache_min_ttl": 0, "cache_max_ttl": 86400,
  "blocking_mode": "null_ip", "blocking_ipv4": "", "blocking_ipv6": "", "blocked_ttl": 10,
  "ratelimit": 50, "refuse_any": true, "dnssec": false, "disable_ipv6": false,
  "allowed_clients": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"],
  "disallowed_clients": [],
  "querylog_enabled": true, "querylog_hours": 168, "anonymize_ip": false,
  "stats_days": 30,
  "lists_update_hours": 24,
  "safesearch": { "enabled": false, "google": true, "bing": true, "duckduckgo": true, "youtube": true, "yandex": true, "pixabay": true }
}
```

| Key | Values |
|---|---|
| `upstreams` | 1–20 addresses, see the table below. Default `https://dns.quad9.net/dns-query`, `https://cloudflare-dns.com/dns-query` |
| `fallback` | 0–10 addresses, used when all `upstreams` fail. Default `https://9.9.9.9/dns-query`, `https://1.1.1.1/dns-query` (by IP: no bootstrap needed, the certificates carry the IPs) |
| `bootstrap` | 0–10 plain IP addresses (optional `:port`), only resolve the host names of encrypted upstreams (the certificate check protects against forged answers; answers are cached 60 s – 1 h and dropped when no resolved address can be reached). Default `9.9.9.9`, `1.1.1.1` |
| `encrypted_only` | default `true`: every entry of `upstreams` and `fallback` must be `tls://`, `https://`, `h3://` or `quic://` (error per entry, e.g. `upstreams.1`: „Nur verschlüsselte Upstreams erlaubt (tls://, https://, h3://, quic://). Klartext-DNS ist nur für bedingte Weiterleitung und private PTR-Anfragen vorgesehen.“). `conditional[].upstream` and `private_upstreams` may be plain only to a private IP (10/8, 172.16/12, 192.168/16, 100.64/10, 127/8, 169.254/16, fc00::/7, fe80::/10, ::1); otherwise they must be encrypted too (error e.g. `conditional.0.upstream` / `private_upstreams.1`: „Bei „Nur verschlüsselte Upstreams“ ist Klartext-DNS nur zu einer privaten IP-Adresse (LAN) erlaubt. Für öffentliche Server tls://, https://, h3:// oder quic:// verwenden.“). With `encrypted_only: false` every valid address is accepted |
| `upstream_mode` | `load_balance` (weighted by response time), `parallel` (all at once, fastest wins), `sequential` (in order) |
| `upstream_timeout_ms` | 500–30000 |
| `conditional` | 0–50 `{domain, upstream}`: queries for the domain and its subdomains go to that upstream. Against own zones and records the more specific one wins: a forwarding below a wildcard's base or below a zone takes the name; a record for exactly the asked name stays local (docs/design.md) |
| `private_ptr` | `true`: reverse lookups for private addresses (RFC 1918, CGNAT, ULA, link-local), including any name below these reverse zones such as DNS-SD browse names (`lb._dns-sd._udp.0.1.168.192.in-addr.arpa`), never go to public upstreams; they go to `private_upstreams` or are answered NXDOMAIN |
| `private_upstreams` | 0–10 addresses |
| `cache_size` | 0–1000000 entries; `cache_min_ttl` 0–3600; `cache_max_ttl` 0–604800 (0 = no limit), min ≤ max |
| `blocking_mode` | `null_ip` (0.0.0.0 / ::), `nxdomain`, `refused`, `custom_ip` (needs `blocking_ipv4` and/or `blocking_ipv6`) |
| `blocked_ttl` | 0–86400 seconds |
| `ratelimit` | queries per second per client IP, 0 = off, max 100000 |
| `refuse_any` | answer `ANY` queries with NOTIMP |
| `dnssec` | set the DO bit towards upstreams |
| `disable_ipv6` | answer `AAAA` with an empty NOERROR |
| `allowed_clients` | IPs/CIDRs (max 200) that may query; empty = everyone (open resolver!) |
| `disallowed_clients` | IPs/CIDRs (max 200), always refused |
| `querylog_hours` | 1–2160 (the log keeps at most 10 000 000 entries in any case, the newest; `PK95DNS_QUERYLOG_MAX_ENTRIES`); `stats_days` 1–90; `lists_update_hours` 0 (off), 1–168 |

Upstream address forms (`upstreams`, `fallback`, `private_upstreams`, `conditional[].upstream`):

| Form | Protocol | Notes |
|---|---|---|
| `9.9.9.9`, `9.9.9.9:53`, `[2620:fe::fe]:53`, `udp://1.1.1.1` | DNS | plain UDP (TCP on truncation), IP only, not encrypted |
| `tcp://1.1.1.1[:53]` | DNS/TCP | plain TCP, IP only, not encrypted |
| `tls://dns.quad9.net[:853]`, `tls://1.1.1.1` | DoT | DNS-over-TLS (RFC 7858) |
| `https://dns.quad9.net[:443]/dns-query` | DoH | DNS-over-HTTPS (RFC 8484) over HTTP/2; path default `/dns-query` |
| `h3://cloudflare-dns.com[:443]/dns-query` | DoH3 | DNS-over-HTTPS over HTTP/3 (QUIC); path default `/dns-query` |
| `quic://dns.adguard-dns.com[:853]`, `quic://94.140.14.14` | DoQ | DNS-over-QUIC (RFC 9250), default port 853 |

Encrypted forms accept a host name or an IP (`[v6]` in brackets); the certificate is always checked against
it (no option to skip). Unknown schemes: „Unbekanntes Protokoll: … (erlaubt: udp, tcp, tls, https, h3, quic)“.

## Cache and upstream test

- `DELETE /api/cache` → `204`.
- `POST /api/upstreams/test` `{"upstreams": ["…"], "bootstrap": ["…"]}` (1–20 addresses, all forms incl. `h3://`
  and `quic://`; `encrypted_only` does not apply to the test) →
  `200 {"results": [{"upstream","ok","ms","error"}]}`. Asks each upstream for `example.org A` in parallel, 4 s per
  upstream, answers within 6 s. Invalid addresses come back with `ok: false` and an error, not as 422. In demo
  mode nothing is sent (see [Demo mode](#demo-mode)).
