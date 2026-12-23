package api

import (
	"strings"
	"testing"

	"pk95dns/internal/config"
	"pk95dns/internal/stats"
)

func TestCountriesPageEmpty(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := pageBody(t, e, "/countries")
	wantIn(t, "countries", body,
		`data-country-table`, `data-geo="{&#34;mode&#34;:&#34;off&#34;,&#34;countries&#34;:[],&#34;resolve_blocked&#34;:true}"`,
		`data-range="hours"`, `value="24" aria-pressed="true"`,
		`data-country-search`, `data-blocked-only`, `data-no-countries`, "Noch keine Länder", `href="/countries?hours=720"`,
		// without a database: the note, and the page looks again by itself
		`data-geo-loading`, `data-refresh="10"`,
		`role="switch" aria-checked="true" aria-labelledby="resolve-label" data-resolve-switch`,
		`data-geo-form`, `data-form="geo"`, `name="mode" value="off" checked`, `id="geo-filter-body" hidden data-filter-body`, "Einrichten",
		`id="g-add"`, `<option value="DE" data-name="Deutschland">🇩🇪 Deutschland</option>`, `data-error="countries"`, `data-error="mode"`,
		"Speichern", `data-geo-attribution`, "IP-Geolocation by DB-IP", "CC BY 4.0",
		`data-row-template`,
	)
	wantNotIn(t, "empty countries", body, "data-load-error", `<tr data-country="DE"`)
}

func TestCountriesPageData(t *testing.T) {
	e := withDemoData(t)
	rec := func(client, status string, countries []string) {
		e.stats.Record(stats.Event{TS: e.now, Client: client, Name: "www.example.com", Status: status, Countries: countries})
	}
	rec("192.0.2.20", "ok", []string{"DE"})
	rec("192.0.2.21", "blocked_country", []string{"CN"})
	s := e.settings.Load().Clone()
	s.Geo = config.Geo{Mode: config.GeoAllow, Countries: []string{"DE", "IS"}, ResolveBlocked: false}
	e.settings.Store(&s)

	body := pageBody(t, e, "/countries")
	wantIn(t, "countries", body,
		`<tr data-country="DE"`, `<tr data-country="IS"`, `data-search="de deutschland"`,
		// the allow filter: chosen boxes, red "nicht erlaubt" on countries it would cut off, the warning
		`name="country.DE" value="DE" data-pick checked`, `name="mode" value="allow" checked`, `aria-expanded="true"`, "Ausblenden",
		`pk-badge pk-badge--red" data-badge>nicht erlaubt`, `data-allow-warning>`, "dann blockiert",
		`data-col-filter>`, `data-label="Länderfilter"`, `pk-bar pk-bar--split`, `--pk-series: var(--pk-blue)`, `--pk-series: var(--pk-red)`,
		`data-error="country.DE"`, `role="switch" aria-checked="false"`, "Stand 01.12.2026", "zurzeit <span data-saved-line>erlaubt nur 2 Länder</span>",
	)
	wantNotIn(t, "countries", body, "data-geo-loading", "data-refresh", `<option value="DE"`, `<option value="IS"`, "data-load-error")
	if strings.Contains(body, `<tr data-country="DE" data-search="de deutschland" data-blocked="0" data-passed="0" hidden`) {
		t.Error("Deutschland hidden without a search")
	}

	// the search and "Nur geblockte" from the address: rows hidden, the values kept
	body = pageBody(t, e, "/countries?hours=168&q=deu&geblockt=1")
	wantIn(t, "search", body, `value="168" aria-pressed="true"`, `value="deu"`, `data-blocked-only checked`)
	if !strings.Contains(body, `data-country="IS" data-search="is island" data-blocked="0" data-passed="0" hidden`) {
		t.Error("Island not hidden by the search")
	}
	body = pageBody(t, e, "/countries?q=zzz")
	if strings.Contains(body, `data-search-empty hidden`) || !strings.Contains(body, "Keine Länder für „zzz“ gefunden.") {
		t.Error("no empty state for a search without hits")
	}
}

func TestCountriesPageLoadError(t *testing.T) {
	e := newEnv(t)
	e.login()
	if _, err := e.st.DB.Exec(`DROP TABLE stats_hours`); err != nil {
		t.Fatal(err)
	}
	body := pageBody(t, e, "/countries")
	wantIn(t, "load error", body, "data-load-error", "PK95 DNS antwortet nicht")
	wantNotIn(t, "load error", body, "data-country-table", "data-geo-form")
}

func TestCountriesNames(t *testing.T) {
	for code, want := range map[string]string{"DE": "🇩🇪 Deutschland", "de": "🇩🇪 Deutschland", "": "Unbekannt", "LAN": "Lokales Netz", "EU": "Europa", "XK": "🇽🇰 Kosovo"} {
		if got := countriesLabel(code); got != want {
			t.Errorf("%q: %q, want %q", code, got, want)
		}
	}
	if got := countriesModeLine("block", 1); got != "blockiert 1 Land" {
		t.Error(got)
	}
	if countriesBadge("CN", "block", []string{"cn"}) != "blockiert" || countriesBadge("US", "allow", []string{"DE"}) != "nicht erlaubt" || countriesBadge("DE", "off", []string{"DE"}) != "" {
		t.Error("badges")
	}
}
