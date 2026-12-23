package api

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"pk95dns/internal/config"
	"pk95dns/internal/demo"
	"pk95dns/internal/dnsserver"
	"pk95dns/internal/geo"
	"pk95dns/internal/stats"
	"pk95dns/internal/upstream"
)

// pageBody opens a page signed in and returns its HTML.
func pageBody(t *testing.T, e *env, path string) string {
	t.Helper()
	w := e.do("GET", path, nil)
	expect(t, w, 200)
	return w.Body.String()
}

func wantIn(t *testing.T, what, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Errorf("%s lacks %q", what, p)
		}
	}
}

func wantNotIn(t *testing.T, what, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if strings.Contains(body, p) {
			t.Errorf("%s has %q", what, p)
		}
	}
}

// withDemoData seeds the sample data of the demo (30 days of statistics with countries) and a
// country database, so both pages show everything they can.
func withDemoData(t *testing.T) *env {
	t.Helper()
	db := &geo.DB{}
	db.LoadStatic("2026-12-01", map[netip.Addr]string{})
	e := newEnv(t, func(d *Deps) { d.Geo = db })
	if err := demo.New(e.now).Seed(e.st, e.stats, e.dir); err != nil {
		t.Fatal(err)
	}
	e.login()
	return e
}

func TestOverviewPageEmpty(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := pageBody(t, e, "/")
	wantIn(t, "overview", body,
		`data-page data-refresh="10"`,
		"PK95 DNS 1.2.3 · DNS auf –",
		`data-range="hours"`, `value="24" aria-pressed="true"`, `value="168" aria-pressed="false"`,
		`data-tile="protection"`, "Aktiv", `pk-tile__icon pk-tile__icon--green`,
		`data-pause-menu`, `data-pause="10"`, `data-pause="0"`, "Bis zum Einschalten",
		`data-tile="queries"`, `href="/log"`, `href="/log?status=blocked"`, `href="/records"`,
		`data-no-queries`, "Keine Anfragen in diesem Zeitraum",
		`data-top="domains-allowed"`, `data-top="countries-blocked"`, `data-top="upstreams"`, "Noch keine Anfragen", "Noch nichts blockiert",
		"Länderfilter: aus",
	)
	// no chart without queries, no country tile with the filter off, no problem without one
	wantNotIn(t, "empty overview", body, "data-pk-chart", `data-tile="country"`, "pk-note--red", "pk-note--yellow", "data-load-error", `data-tile="answer"`+"x")
	if !strings.Contains(body, `<b>–</b><small>Antwortzeit</small>`) {
		t.Error("answer time without queries is not –")
	}
}

func TestOverviewPageData(t *testing.T) {
	e := withDemoData(t)
	e.settings.Store(func() *config.Settings {
		s := e.settings.Load().Clone()
		s.Geo = config.Geo{Mode: config.GeoBlock, Countries: []string{"CN", "RU"}}
		return &s
	}())
	// one blocked and one cached query now, so the current hour has every part
	e.stats.Record(stats.Event{TS: e.now, Client: "192.0.2.20", Name: "ads.example.net", Status: "blocked"})
	e.stats.Record(stats.Event{TS: e.now, Client: "192.0.2.20", Name: "www.example.com", Status: "ok", Cached: true})
	for _, path := range []string{"/", "/?hours=168", "/?hours=720", "/?hours=5"} {
		body := pageBody(t, e, path)
		wantIn(t, path, body, `class="pk-chart" data-pk-chart`, `"type":"bars"`,
			// stacked from below: cache green, upstream blue, blocked red (red never on green)
			`{"name":"Aus dem Cache","color":"green"`, `{"name":"Vom Upstream","color":"blue"`, `{"name":"Blockiert","color":"red"`,
			`"extra":{"name":"Alle Anfragen"`,
			`data-tile="country"`, "Länderfilter: blockiert 2 Länder", `href="/log?status=country"`,
			`class="pk-rank"`, `pk-bar pk-bar--red`, `style="--pk-value: 100%"`, `href="/countries"`,
			`href="/log?client=`, "blockiert</span>",
		)
		wantNotIn(t, path, body, "data-no-queries", "data-load-error")
	}
	if body := pageBody(t, e, "/?hours=720"); !strings.Contains(body, `value="720" aria-pressed="true"`) || !strings.Contains(body, `.2026"`) {
		t.Error("30 days: switcher or daily labels missing")
	}
	if body := pageBody(t, e, "/?hours=5"); !strings.Contains(body, `value="24" aria-pressed="true"`) {
		t.Error("an unknown period is not 24 hours")
	}
}

func TestOverviewPageProtectionAndProblems(t *testing.T) {
	e := newEnv(t)
	e.login()
	set := func(f func(s *config.Settings)) {
		s := e.settings.Load().Clone()
		f(&s)
		e.settings.Store(&s)
	}
	// paused: grey, not yellow, with the way back on
	set(func(s *config.Settings) {
		s.ProtectionEnabled = false
		s.ProtectionPausedUntil = e.now.Add(10 * time.Minute).UnixMilli()
	})
	body := pageBody(t, e, "/")
	wantIn(t, "paused", body, "Pausiert bis ", `data-protection-on`, "Schutz jetzt einschalten", "Nichts wird blockiert.")
	wantNotIn(t, "paused", body, "pk-tile__icon--yellow", "pk-tile__icon pk-tile__icon--green", "data-pause-menu")
	// off
	set(func(s *config.Settings) { s.ProtectionPausedUntil = 0 })
	body = pageBody(t, e, "/")
	wantIn(t, "off", body, "Ausgeschaltet", "Schutz einschalten")

	// the DNS port is taken and the upstreams fail: problems on top, each with its way on
	e.api.d.DNSStatus = func() dnsserver.ListenStatus {
		return dnsserver.ListenStatus{Listen: "0.0.0.0:53", Error: "listen udp 0.0.0.0:53: address already in use"}
	}
	e.api.d.Upstreams = func() []upstream.Health {
		return []upstream.Health{{Address: "192.0.2.53", OK: false, Queries: 4, LastError: "i/o timeout"}, {Address: "198.51.100.53", OK: true, Queries: 9},
			{Address: "2001:db8::53", OK: false}} // never asked: no failure
	}
	body = pageBody(t, e, "/")
	wantIn(t, "problems", body, `data-note="not-listening"`, "Der DNS-Server läuft nicht", "address already in use", "pk-note pk-note--red",
		`data-note="upstreams"`, "pk-note pk-note--yellow", "Upstream nicht erreichbar", `<span class="pk-mono">192.0.2.53</span>: i/o timeout`,
		`href="/settings">Upstreams prüfen`, "DNS auf 0.0.0.0:53")
	wantNotIn(t, "problems", body, "2001:db8::53", "Kein Upstream erreichbar")
	if strings.Index(body, `data-note="not-listening"`) > strings.Index(body, `data-tiles`) {
		t.Error("the problem is not above the key figures")
	}
}

func TestOverviewPageLoadError(t *testing.T) {
	e := newEnv(t)
	e.login()
	if _, err := e.st.DB.Exec(`DROP TABLE stats_hours`); err != nil {
		t.Fatal(err)
	}
	body := pageBody(t, e, "/")
	wantIn(t, "load error", body, "data-load-error", "PK95 DNS antwortet nicht", `data-tile="protection"`)
	wantNotIn(t, "load error", body, "data-pk-chart", `data-top="upstreams"`)
}

func TestOverviewFormats(t *testing.T) {
	for in, want := range map[int64]string{0: "0", 9999: "9.999", 12345: "12,3 Tsd.", 61500: "61,5 Tsd.", 2_000_000: "2 Mio.", 1_250_000: "1,3 Mio."} {
		if got := overviewCompact(in); got != want {
			t.Errorf("compact %d: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[float64]string{0: "0 %", 0.05: "<0,1 %", 15: "15 %", 12.34: "12,3 %"} {
		if got := overviewPct(in); got != want {
			t.Errorf("pct %v: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[float64]string{0.05: "<0,1 ms", 6.94: "6,9 ms", 120.4: "120 ms", 1250: "1,25 s"} {
		if got := overviewMS(in); got != want {
			t.Errorf("ms %v: %q, want %q", in, got, want)
		}
	}
}
