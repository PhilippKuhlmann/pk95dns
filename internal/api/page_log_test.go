package api

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"pk95dns/internal/store"
)

// logBody opens the query log page signed in and returns its HTML.
func (e *env) logBody(path string) string {
	e.t.Helper()
	w := e.do("GET", path, nil)
	expect(e.t, w, 200)
	return w.Body.String()
}

func logHas(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(body, s) {
			t.Errorf("body lacks %q", s)
		}
	}
}

func logLacks(t *testing.T, body string, unwanted ...string) {
	t.Helper()
	for _, s := range unwanted {
		if strings.Contains(body, s) {
			t.Errorf("body has %q", s)
		}
	}
}

func TestLogPageEmpty(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := e.logBody("/log")
	logHas(t, body, "<h1>Abfragen</h1>", `src="/static/pages/log.js?v=1.2.3"`, "data-log-auto", "Automatisch aktualisieren: aus",
		"data-log-reload", "data-log-clear", `id="log-search"`, `id="log-client"`, `id="log-status"`,
		`<option value="all" selected>Alle Anfragen</option>`, "Noch keine Abfragen", "data-log-body")
	// no filter: no reset, no table; the live view starts off (no data-refresh)
	logLacks(t, body, "data-log-reset", `id="log-table"`, "data-refresh", "data-log-off", "data-load-error")
}

func TestLogPageRows(t *testing.T) {
	e := newEnv(t)
	e.login()
	if err := e.st.SaveCustomRules("@@||allowed.example.com^\n||own.example.net^\n"); err != nil {
		t.Fatal(err)
	}
	qs := []store.Query{
		{TS: 1765771807000, ClientIP: "192.0.2.40", ClientName: "Kinder-Tablet", Name: "ads.example.com", QType: "A", Status: "blocked", Reason: "list",
			Rule: "||ads.example.com^", Rcode: "NOERROR", Answer: "0.0.0.0", ElapsedMS: 0.05},
		{TS: 1765771808000, ClientIP: "192.0.2.41", Name: "www.example.org", QType: "AAAA", Status: "ok", Upstream: "198.51.100.53:53", Rcode: "NOERROR",
			Answer: "2001:db8::1", ElapsedMS: 23.4, Cached: true, Country: "DE"},
		{TS: 1765771809000, ClientIP: "192.0.2.42", Name: "allowed.example.com", QType: "A", Status: "allowed", Reason: "custom", Rcode: "NOERROR", ElapsedMS: 1234},
		{TS: 1765771810000, ClientIP: "192.0.2.43", Name: "shop.example.net", QType: "A", Status: "blocked_country", Reason: "country", Country: "US", Rcode: "NOERROR"},
		{TS: 1765771811000, ClientIP: "192.0.2.44", Name: "own.example.net", QType: "A", Status: "blocked", Reason: "custom", Rcode: "NOERROR"},
		{TS: 1765771812000, ClientIP: "192.0.2.45", Name: "", QType: "NS", Status: "refused", Reason: "access", Rcode: "REFUSED"},
	}
	if err := e.st.InsertQueries(qs); err != nil {
		t.Fatal(err)
	}
	body := e.logBody("/log")
	logHas(t, body, `id="log-table"`, "6 Abfragen geladen",
		// client: name and address, a click filters
		`data-log-client="192.0.2.40"`, "Kinder-Tablet", `<small class="pk-mono">192.0.2.40</small>`,
		// states in the words and colours of badges.html
		`<span class="pk-state pk-state--red">Blockiert</span>`, `<span class="pk-state ">Weitergeleitet</span>`,
		`<span class="pk-state pk-state--green">Erlaubt</span>`, `<span class="pk-state pk-state--red">Land blockiert</span>`,
		`<span class="pk-state pk-state--yellow">Abgelehnt</span>`,
		// reasons, rule, type, cache, answer and time
		`data-pk-tip="Liste · Regel: ||ads.example.com^">Liste`, "Regel: </span>||ads.example.com^", `<span class="pk-tag">AAAA</span>`, `<span class="pk-tag">aus dem Cache</span>`,
		"2001:db8::1", "NOERROR · 198.51.100.53:53", "&lt;0,1 ms", "23 ms", "1,23 s", "Zugriff nicht erlaubt",
		`data-country-flag="DE"`, "🇩🇪", `Länderfilter · <span data-country="US">US</span>`, `href="/countries"`,
		// quick rules: blocked by a list → allow; own block → remove and allow; own allow → remove and block
		`aria-label="ads.example.com erlauben"`, `aria-label="Eigene Regel für allowed.example.com entfernen" data-pk-tip="Eigene Regel (erlaubt) entfernen" data-log-quick="remove">`,
		`aria-label="Eigene Regel für own.example.net entfernen" data-pk-tip="Eigene Regel (blockiert) entfernen" data-log-quick="remove">`,
		`data-domain="www.example.org" data-own="" data-blocked="false" data-quickable="true"`)
	// the offered rule is shown, the other one hidden
	for domain, offer := range map[string]string{"ads.example.com": "allow", "www.example.org": "block", "allowed.example.com": "block", "own.example.net": "allow"} {
		other := map[string]string{"allow": "block", "block": "allow"}[offer]
		logHas(t, body, fmt.Sprintf(`data-log-quick="%s">`, offer))
		row := regexp.MustCompile(`(?s)<tr data-domain="` + regexp.QuoteMeta(domain) + `".*?</tr>`).FindString(body)
		if !strings.Contains(row, `data-log-quick="`+offer+`">`) || !strings.Contains(row, `data-log-quick="`+other+`" hidden>`) {
			t.Errorf("%s: wants %s offered: %s", domain, offer, row)
		}
	}
	// the query of the root gets no quick rule
	if row := regexp.MustCompile(`(?s)<tr>\s*<td><span[^>]*><span class="dns-log-day">[^<]*</span>[^<]*</span></td>\s*<td data-label="Client">\s*<button[^>]*data-log-client="192.0.2.45".*?</tr>`).FindString(body); row == "" || strings.Contains(row, "data-log-quick") {
		t.Errorf("root query row: %q", row)
	}
	// newest first; no more rows than 50, so no "Mehr laden"
	if strings.Index(body, "192.0.2.45") > strings.Index(body, "192.0.2.40") {
		t.Error("not newest first")
	}
	logLacks(t, body, "data-log-more")
}

func TestLogPagePaging(t *testing.T) {
	e := newEnv(t)
	e.login()
	var qs []store.Query
	for i := range 60 {
		qs = append(qs, store.Query{TS: int64(1765771800000 + i*1000), ClientIP: "192.0.2.40", Name: fmt.Sprintf("host%02d.example.com", i), QType: "A", Status: "ok"})
	}
	if err := e.st.InsertQueries(qs); err != nil {
		t.Fatal(err)
	}
	body := e.logBody("/log")
	logHas(t, body, "50 Abfragen geladen", "host59.example.com", "host10.example.com")
	logLacks(t, body, "host09.example.com")
	m := regexp.MustCompile(`data-log-more="(\d+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no Mehr laden")
	}
	// the next page: the 10 older ones, no further button
	body = e.logBody("/log?before=" + m[1])
	logHas(t, body, "10 Abfragen geladen", "host09.example.com", "host00.example.com")
	logLacks(t, body, "host10.example.com", "data-log-more")
}

func TestLogPageFilters(t *testing.T) {
	e := newEnv(t)
	e.login()
	if err := e.st.InsertQueries([]store.Query{
		{TS: 1765771807000, ClientIP: "192.0.2.40", Name: "ads.example.com", QType: "A", Status: "blocked"},
		{TS: 1765771808000, ClientIP: "192.0.2.41", Name: "www.example.org", QType: "A", Status: "ok"},
		{TS: 1765771809000, ClientIP: "192.0.2.40", Name: "mail.example.org", QType: "A", Status: "ok"},
	}); err != nil {
		t.Fatal(err)
	}
	body := e.logBody("/log?search=example.org&client=192.0.2.40&status=allowed")
	logHas(t, body, `value="example.org"`, `value="192.0.2.40"`, `<option value="allowed" selected>Erlaubt</option>`, "data-log-reset",
		"mail.example.org", "1 Abfrage geladen")
	logLacks(t, body, "ads.example.com", "www.example.org")

	body = e.logBody("/log?status=blocked")
	logHas(t, body, "ads.example.com", `<option value="blocked" selected>Blockiert</option>`)
	logLacks(t, body, "mail.example.org")

	// nothing matches: says so and offers the reset
	body = e.logBody("/log?search=nothing.example")
	logHas(t, body, "Keine passenden Abfragen", "data-log-reset")
	logLacks(t, body, `id="log-table"`)

	// an unknown status counts as all
	body = e.logBody("/log?status=nonsense")
	logHas(t, body, `<option value="all" selected>Alle Anfragen</option>`, "3 Abfragen geladen")
	logLacks(t, body, "data-log-reset")
}

func TestLogPageLogOff(t *testing.T) {
	e := newEnv(t)
	e.login()
	s := e.settings.Load().Clone()
	s.QuerylogEnabled = false
	e.settings.Store(&s)
	logHas(t, e.logBody("/log"), "data-log-off", "Das Abfragelog ist ausgeschaltet", `href="/settings"`)
}

func TestLogPageAPIError(t *testing.T) {
	e := newEnv(t)
	e.login()
	if _, err := e.st.DB.Exec(`DROP TABLE queries`); err != nil {
		t.Fatal(err)
	}
	body := e.logBody("/log?search=example.com")
	logHas(t, body, "data-load-error", "PK95 DNS antwortet nicht", `value="example.com"`, "data-log-reset")
	logLacks(t, body, `id="log-table"`, "Noch keine Abfragen")
}

func TestLogTook(t *testing.T) {
	for ms, want := range map[float64]string{0: "<0,1 ms", 0.05: "<0,1 ms", 2: "2 ms", 2.34: "2,3 ms", 48.6: "49 ms", 1000: "1 s", 1250: "1,25 s", 2500: "2,5 s"} {
		if got := logTook(ms); got != want {
			t.Errorf("logTook(%v) = %q, want %q", ms, got, want)
		}
	}
	for _, c := range []struct {
		quickable, blocked bool
		own, want          string
	}{
		{true, true, "", "allow"}, {true, false, "", "block"}, {true, false, "block", "allow"}, {true, true, "allow", ""},
		{true, false, "allow", "block"}, {false, true, "", ""},
	} {
		if got := logOffer(c.quickable, c.blocked, c.own); got != c.want {
			t.Errorf("logOffer(%v, %v, %q) = %q, want %q", c.quickable, c.blocked, c.own, got, c.want)
		}
	}
}
