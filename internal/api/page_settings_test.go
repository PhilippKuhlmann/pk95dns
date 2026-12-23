package api

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"pk95dns/internal/cache"
	"pk95dns/internal/config"
	"pk95dns/internal/upstream"
)

// settingsFailGet makes GET path of the API answer 500, as a broken store would; the page itself
// still renders.
func settingsFailGet(e *env, path string) {
	orig := e.api.handler
	e.api.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == path {
			writeError(w, http.StatusInternalServerError, "Die Datenbank antwortet nicht.")
			return
		}
		orig.ServeHTTP(w, r)
	})
}

func settingsGetPage(t *testing.T, e *env, path string) string {
	t.Helper()
	w := e.do("GET", path, nil)
	expect(t, w, 200)
	return w.Body.String()
}

func settingsHas(t *testing.T, page, name string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(page, s) {
			t.Errorf("%s lacks %q", name, s)
		}
	}
}

func TestSettingsPage(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.Upstreams = func() []upstream.Health {
			return []upstream.Health{
				{Address: "https://dns.example.com/dns-query", OK: true, AvgMS: 12.4, Queries: 1234, Failures: 2},
				{Address: "tls://dns2.example.com", Queries: 10, Failures: 10, LastError: "Zeitüberschreitung"},
				{Address: "quic://dns3.example.com"},
			}
		}
		d.CacheStats = func() cache.Stats { return cache.Stats{Entries: 1500, Hits: 3, Misses: 1} }
	})
	e.login()
	s := config.Defaults()
	s.Upstreams = []string{"https://dns.example.com/dns-query", "tls://dns2.example.com"}
	s.Conditional = []config.Conditional{{Domain: "heim.example.com", Upstream: "192.0.2.1"}, {Domain: "lab.example.com", Upstream: "192.0.2.2"}}
	s.AllowedClients = []string{}
	s.BlockingMode = config.BlockCustomIP
	s.BlockingIPv4 = "192.0.2.9"
	s.SafeSearch = config.SafeSearch{Enabled: true, Google: true}
	e.settings.Store(&s)

	page := settingsGetPage(t, e, "/settings")
	settingsHas(t, page, "settings",
		`<script src="/static/pages/settings.js?v=1.2.3" defer></script>`,
		// every section, each with its own form and "Speichern"
		`data-form="upstreams"`, `data-form="routing"`, `data-form="access"`, `data-form="blocking"`, `data-form="cache"`,
		`data-form="log"`, `data-form="safesearch"`, `data-form="lists"`, `data-form="konto"`,
		`id="weiterleitung"`, `id="konto"`,
		// values from the API
		"https://dns.example.com/dns-query\ntls://dns2.example.com</textarea>",
		`name="conditional.0.domain"`, `value="heim.example.com"`, `name="conditional.1.upstream"`, `value="192.0.2.2"`,
		`name="upstream_timeout_ms" type="number" min="500" max="30000" step="100" value="4000" required`,
		`<option value="load_balance" selected>`, `<option value="custom_ip" selected>`, `value="192.0.2.9"`,
		`name="safesearch.enabled" data-safesearch-on checked`, `name="safesearch.google" checked`, `name="safesearch.bing">`,
		`name="querylog_hours" type="number" min="1" max="2160" value="168"`,
		"10 Millionen Einträge",
		`data-upstream-test>Testen</button>`, `data-clear="cache">Cache leeren`, `data-clear="querylog"`, `data-clear="stats"`,
		// the state since the start: word and colour, numbers in German
		"1.500 Einträge, 75 % der Anfragen aus dem Cache beantwortet.",
		`<span class="pk-state pk-state--green">Erreichbar</span>`, "1.234 Anfragen · 2 Fehler · 12 ms",
		`<span class="pk-state pk-state--red">Fehler</span>`, "Zeitüberschreitung",
		`<span class="pk-state ">Unbekannt</span>`,
		// the password change: write-only fields
		`name="new" type="password" autocomplete="new-password"`, `autocomplete="current-password"`, "Passwort ändern",
		`pk-label--required`,
	)
	// shown or hidden by the stored values
	if regexp.MustCompile(`data-open-resolver hidden`).MatchString(page) {
		t.Error("open resolver note hidden without allowed clients")
	}
	if regexp.MustCompile(`data-custom-ip hidden`).MatchString(page) || regexp.MustCompile(`data-safesearch-engines hidden`).MatchString(page) {
		t.Error("custom address or engines hidden although on")
	}
	if regexp.MustCompile(`type="password"[^>]*value=`).MatchString(page) {
		t.Error("password field with a value")
	}
	if strings.Contains(page, "data-load-error") {
		t.Error("load error with data")
	}
}

func TestSettingsPageDefaults(t *testing.T) {
	e := newEnv(t)
	e.login()
	page := settingsGetPage(t, e, "/settings")
	settingsHas(t, page, "settings", `data-open-resolver hidden`, `data-forward-head hidden`, `data-safesearch-engines hidden`,
		`data-custom-ip hidden`, `<option value="null_ip" selected>`, `data-forward-template`,
		"0 Einträge, 0 % der Anfragen aus dem Cache beantwortet.")
	// no upstream has answered yet: no state panel without data
	if strings.Contains(page, "Zustand seit dem Start") {
		t.Error("state panel without upstreams")
	}
	if strings.Count(page, `name="conditional.`) != 2 { // only the row template
		t.Errorf("forwarding rows without forwardings: %d fields", strings.Count(page, `name="conditional.`))
	}
}

func TestSettingsPageAPIError(t *testing.T) {
	e := newEnv(t)
	e.login()
	settingsFailGet(e, "/api/settings")
	page := settingsGetPage(t, e, "/settings")
	settingsHas(t, page, "settings", "data-load-error", "PK95 DNS antwortet nicht", "Die Datenbank antwortet nicht.",
		// the own account stays usable
		`id="konto"`, `autocomplete="new-password"`, "Passwort ändern")
	if strings.Contains(page, `data-form="upstreams"`) {
		t.Error("settings forms without settings")
	}

	// without the status the forms are enough
	e = newEnv(t)
	e.login()
	settingsFailGet(e, "/api/status")
	page = settingsGetPage(t, e, "/settings")
	settingsHas(t, page, "settings", `data-form="upstreams"`, `data-form="cache"`)
	if strings.Contains(page, "data-load-error") || strings.Contains(page, "data-cache-line") {
		t.Error("status error shown or cache line without status")
	}
}

func TestSettingsFormats(t *testing.T) {
	for in, want := range map[float64]string{0: "<0,1 ms", 0.05: "<0,1 ms", 4.25: "4,2 ms", 4: "4 ms", 38.6: "39 ms", 1250: "1,25 s", 2000: "2 s"} {
		if got := settingsMS(in); got != want {
			t.Errorf("settingsMS(%v) = %q, want %q", in, got, want)
		}
	}
	for _, c := range []struct {
		part, total int64
		want        string
	}{{0, 0, "0 %"}, {1, 2000, "<0,1 %"}, {1, 3, "33,3 %"}, {3, 4, "75 %"}, {5, 5, "100 %"}} {
		if got := settingsShare(c.part, c.total); got != c.want {
			t.Errorf("settingsShare(%d, %d) = %q, want %q", c.part, c.total, got, c.want)
		}
	}
}
