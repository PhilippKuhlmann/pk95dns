package api

import (
	"net/http"
	"strings"
	"testing"

	"pk95dns/internal/config"
)

// failAPI makes the in-process API answer 500 for the given paths (the pages' data).
func failAPI(e *env, paths ...string) {
	next := e.api.handler
	e.api.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, p := range paths {
			if r.URL.Path == p {
				writeError(w, http.StatusInternalServerError, "Die Datenbank antwortet nicht.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// page fetches a page signed in and checks that it renders.
func page(t *testing.T, e *env, path string) string {
	t.Helper()
	w := e.do("GET", path, nil)
	expect(t, w, http.StatusOK)
	return w.Body.String()
}

func contains(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(body, s) {
			t.Errorf("page lacks %q", s)
		}
	}
}

func lacks(t *testing.T, body string, unwanted ...string) {
	t.Helper()
	for _, s := range unwanted {
		if strings.Contains(body, s) {
			t.Errorf("page has %q", s)
		}
	}
}

func TestRecordsPageEmpty(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := page(t, e, "/records")
	contains(t, body,
		"<h1>DNS-Einträge</h1>", `src="/static/pages/records.js?v=1.2.3"`,
		"Noch keine Zonen", "Noch keine DNS-Einträge", "Keine Weiterleitungen", `href="/settings#weiterleitung"`,
		`data-zone-new`, `data-record-new`, `id="zone-dialog"`, `id="record-dialog"`,
		`name="primary_ns"`, `name="priority"`, `name="weight"`, `name="port"`, `name="ptr"`, `name="enabled"`,
		`data-error="name"`, `data-error="value"`, `data-error="ttl"`, `data-error="port"`, `data-error="managed_by"`,
		`pk-label--required`, `data-filter="zone"`, `data-filter="type"`, `data-filter="q"`)
	lacks(t, body, "data-load-error", `id="records"`, `id="zones"`, "Filter zurücksetzen")
}

func TestRecordsPageWithData(t *testing.T) {
	e := newEnv(t)
	e.login()
	expect(t, e.do("POST", "/api/zones", map[string]any{"name": "muster.internal"}), http.StatusCreated)
	expect(t, e.do("POST", "/api/zones", map[string]any{"name": "example.com"}), http.StatusCreated)
	for _, rec := range []map[string]any{
		{"name": "nas.muster.internal", "type": "A", "value": "192.0.2.10", "ptr": true},
		{"name": "_ldap._tcp.muster.internal", "type": "SRV", "value": "ldap.muster.internal", "priority": 5, "weight": 2, "port": 389},
		{"name": "muster.internal", "type": "MX", "value": "mail.muster.internal", "priority": 10},
		{"name": "muster.internal", "type": "TXT", "value": "v=spf1 mx -all " + strings.Repeat("x", 200)},
		{"name": "app.example.net", "type": "AAAA", "value": "2001:db8::10", "enabled": false, "managed_by": "core"},
	} {
		expect(t, e.do("POST", "/api/records", rec), http.StatusCreated)
	}
	s := config.Defaults()
	s.Conditional = []config.Conditional{{Domain: "ad.muster.internal", Upstream: "192.0.2.53"}}
	e.settings.Store(&s)

	body := page(t, e, "/records")
	contains(t, body,
		`id="zones"`, `id="records"`, `id="forwards"`, "ad.<wbr>muster.<wbr>internal", "192.<wbr>0.<wbr>2.<wbr>53",
		`href="/records?zone=1"`, `data-zone-show="1"`, `aria-label="Zone muster.internal aktiv"`,
		// example.com is public, muster.internal is not
		`<span class="pk-badge pk-badge--yellow">Öffentliche Domain</span>`,
		// record types are grey tags, the extras of MX/SRV too
		`<span class="pk-tag pk-mono">SRV</span>`, "+PTR", "Priorität 5", "Gewicht 2", "Port 389", "Priorität 10",
		"Zone muster.<wbr>internal", "Einzeleintrag", "von Core",
		// a disabled record is muted, its switch off
		`class="pk-table__off"`, `aria-checked="false"`,
		`aria-label="nas.muster.internal A löschen"`, `data-pk-tip="Löschen"`, `pk-table pk-table--stack`, "5 Einträge")
	if n := strings.Count(body, "Öffentliche Domain</span>"); n != 1 {
		t.Errorf("%d public zone badges, want 1", n)
	}
	// a long TXT value is cut, the tooltip has all of it
	if !strings.Contains(body, " …</span>") || !strings.Contains(body, `data-pk-tip="v=spf1 mx -all xxx`) {
		t.Error("TXT value not cut with its tooltip")
	}
	lacks(t, body, "Noch keine", "data-load-error")
}

func TestRecordsPageFilters(t *testing.T) {
	e := newEnv(t)
	e.login()
	expect(t, e.do("POST", "/api/zones", map[string]any{"name": "muster.internal"}), http.StatusCreated)
	for _, rec := range []map[string]any{
		{"name": "nas.muster.internal", "type": "A", "value": "192.0.2.10"},
		{"name": "drucker.muster.internal", "type": "CNAME", "value": "nas.muster.internal"},
		{"name": "www.example.com", "type": "A", "value": "198.51.100.7"},
	} {
		expect(t, e.do("POST", "/api/records", rec), http.StatusCreated)
	}
	rows := func(body string) int { return strings.Count(body, "data-record=") }

	body := page(t, e, "/records?type=A")
	if rows(body) != 2 {
		t.Errorf("type=A: %d rows", rows(body))
	}
	contains(t, body, `<option value="A" selected>A</option>`, "Filter zurücksetzen", "passen zu den Filtern")

	body = page(t, e, "/records?zone=0")
	if rows(body) != 1 || !strings.Contains(body, "www.<wbr>example.<wbr>com") {
		t.Errorf("zone=0: %d rows", rows(body))
	}
	contains(t, body, `<option value="0" selected>Einzeleinträge</option>`)

	body = page(t, e, "/records?zone=1&q=drucker")
	if rows(body) != 1 {
		t.Errorf("zone=1&q=drucker: %d rows", rows(body))
	}
	contains(t, body, `<option value="1" selected>muster.internal</option>`, `value="drucker"`, `aria-current="true"`)

	// nothing matches: the empty state of a filter
	body = page(t, e, "/records?q=nichts")
	contains(t, body, "Keine passenden Einträge", "data-filter-reset")
	lacks(t, body, "Noch keine DNS-Einträge")

	// unknown values are ignored like before
	body = page(t, e, "/records?type=NS&zone=abc")
	if rows(body) != 3 {
		t.Errorf("ignored filters: %d rows", rows(body))
	}
	lacks(t, body, "Filter zurücksetzen")
}

func TestRecordsPageAPIError(t *testing.T) {
	e := newEnv(t)
	e.login()
	failAPI(e, "/api/records", "/api/settings")
	body := page(t, e, "/records")
	contains(t, body, "data-load-error", "PK95 DNS antwortet nicht", "Die Datenbank antwortet nicht.")
	// no "nothing there" while something failed, no forwarding without the settings
	lacks(t, body, "Noch keine DNS-Einträge", "Noch keine Zonen", "data-forwards")
	// zones that did answer stay
	expect(t, e.do("POST", "/api/zones", map[string]any{"name": "muster.internal"}), http.StatusCreated)
	contains(t, page(t, e, "/records"), "data-load-error", `id="zones"`)

	e2 := newEnv(t)
	e2.login()
	failAPI(e2, "/api/zones")
	body = page(t, e2, "/records")
	contains(t, body, "data-load-error", "data-forwards")
	lacks(t, body, "data-zones") // no zones and the zones failed: the panel is left out
}
