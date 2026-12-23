package api

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"pk95dns/internal/config"
	"pk95dns/internal/stats"
	"pk95dns/internal/store"
)

func TestClientsPageEmpty(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := e.logBody("/clients")
	logHas(t, body, "<h1>Clients</h1>", `src="/static/pages/clients.js?v=1.2.3"`, "Client hinzufügen", "data-client-new",
		"Noch keine Clients", "Lege einen Client an", "Zuletzt gesehen", "Noch keine Anfragen",
		// the dialog with all fields of before
		`id="client-dialog"`, `name="name"`, `name="ids"`, `name="use_global_settings"`, `name="filtering_enabled"`, `name="safesearch.enabled"`,
		`name="safesearch.google"`, `name="safesearch.pixabay"`, `name="use_global_services"`, `name="blocked_services"`,
		`data-error="name"`, `data-error="ids"`, `data-error="safesearch"`, `data-error="blocked_services"`,
		`class="pk-label pk-label--required" for="c-name"`, `class="pk-label pk-label--required" for="c-ids"`, "data-pk-close", "Speichern",
		"Soziale Netzwerke")
	logLacks(t, body, `id="clients-table"`, `id="recent-table"`, "data-load-error", "data-refresh")
}

func TestClientsPageRows(t *testing.T) {
	e := newEnv(t)
	e.login()
	ss := config.Defaults().SafeSearch
	ss.Enabled = true
	for _, c := range []store.Client{
		{Name: "Kinder-Tablet", IDs: []string{"192.0.2.40", "2001:db8::40"}, FilteringEnabled: true, SafeSearch: ss, BlockedServices: []string{"tiktok"}},
		{Name: "Büro", IDs: []string{"198.51.100.0/24"}, UseGlobalSettings: true, UseGlobalServices: true, BlockedServices: []string{}},
		{Name: "Gast", IDs: []string{"192.0.2.60"}, FilteringEnabled: false, BlockedServices: []string{}},
	} {
		if _, err := e.st.CreateClient(c); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	e.stats.Record(stats.Event{TS: now, Client: "192.0.2.40", Name: "a.example.com", Status: "ok"})
	e.stats.Record(stats.Event{TS: now, Client: "192.0.2.40", Name: "ads.example.com", Status: "blocked"})
	e.stats.Record(stats.Event{TS: now, Client: "192.0.2.99", Name: "a.example.com", Status: "ok"})
	body := e.logBody("/clients")
	logHas(t, body, `id="clients-table"`, `id="clients-search"`, `data-pk-filter="#clients-table"`, "3 Clients",
		// sorted by name, sortable headers, actions as icon buttons that name the client
		`<th aria-sort="ascending"><button type="button">Name</button></th>`, `aria-label="Kinder-Tablet bearbeiten"`, `aria-label="Büro löschen"`,
		`<td data-label="Adressen" class="pk-mono dns-nowrap">192.0.2.40<br>2001:db8::40</td>`,
		`<span class="pk-state pk-state--green">An</span>`, `<td data-label="Filter"><span class="pk-state">Aus</span></td>`,
		`<span class="pk-muted">Global</span>`, `<span class="pk-muted">Keine blockiert</span>`, "TikTok",
		// the devices of the last day: known ones name their client, others can become one
		`id="recent-table"`, `data-pk-filter="#recent-table"`, "2 Geräte", `<span class="pk-tag" data-pk-tip="Gehört zum Client Kinder-Tablet">Kinder-Tablet</span>`,
		`aria-label="192.0.2.99 als Client anlegen"`, `data-ip="192.0.2.99"`, `data-label="Blockiert" class="pk-table__num dns-col-800" data-value="1"`)
	if strings.Index(body, ">Büro</td>") > strings.Index(body, ">Gast</td>") || strings.Index(body, ">Gast</td>") > strings.Index(body, ">Kinder-Tablet</td>") {
		t.Error("clients not sorted by name")
	}
	// the row carries the client for the dialog
	m := regexp.MustCompile(`<tr data-client="([^"]+)">\s*<td class="dns-nowrap">Kinder-Tablet</td>`).FindStringSubmatch(body)
	if m == nil || !strings.Contains(m[1], "tiktok") || !strings.Contains(m[1], "192.0.2.40") {
		t.Errorf("row data: %v", m)
	}
}

func TestClientsPageSearchInAddress(t *testing.T) {
	e := newEnv(t)
	e.login()
	if _, err := e.st.CreateClient(store.Client{Name: "Kinder-Tablet", IDs: []string{"192.0.2.40"}, UseGlobalSettings: true, UseGlobalServices: true}); err != nil {
		t.Fatal(err)
	}
	e.stats.Record(stats.Event{TS: time.Now(), Client: "192.0.2.99", Name: "a.example.com", Status: "ok"})
	body := e.logBody("/clients?search=Tablet&seen=192.0.2")
	logHas(t, body, `id="clients-search" type="search" name="search" value="Tablet"`, `id="recent-search" type="search" name="seen" value="192.0.2"`,
		"Kein Client passt dazu", "Kein Gerät passt dazu", "data-search-clear")
}

func TestClientsPageAPIError(t *testing.T) {
	e := newEnv(t)
	e.login()
	if _, err := e.st.DB.Exec(`DROP TABLE clients`); err != nil {
		t.Fatal(err)
	}
	body := e.logBody("/clients")
	logHas(t, body, "data-load-error", "PK95 DNS antwortet nicht")
	logLacks(t, body, `id="clients-table"`, "Noch keine Clients", `id="client-dialog"`, "data-client-new")
}
