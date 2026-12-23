package api

import (
	"strings"
	"testing"

	"pk95dns/internal/filter"
)

func TestServicesPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	var social []string
	for _, s := range filter.Services() {
		if s.Group == "social" {
			social = append(social, s.ID)
		}
	}
	if len(social) < 2 {
		t.Fatalf("too few social services: %v", social)
	}
	blocked := append([]string{"tiktok"}, social...)
	expect(t, e.do("PUT", "/api/services", map[string]any{"blocked": blocked}), 200)

	page := settingsGetPage(t, e, "/services")
	settingsHas(t, page, "services",
		`<script src="/static/pages/services.js?v=1.2.3" defer></script>`,
		`data-form="services"`, `data-saved="[`, `"tiktok"`,
		`<h2 class="pk-panel__title" id="g-social">Soziale Netzwerke</h2>`,
		`name="blocked" value="tiktok" checked`,
		// a group with all services blocked offers "Keinen", the others "Alle"
		`aria-label="Keinen Dienst in Soziale Netzwerke sperren">Keinen</button>`,
		`aria-label="Alle Dienste in Spiele sperren">Alle</button>`,
		`>0 von `,
		`data-error="blocked"`,
		`<button type="submit" class="pk-btn">Speichern</button>`,
	)
	if !strings.Contains(page, servicesCount(len(servicesDedupe(blocked)))+"</span>") {
		t.Errorf("save bar lacks %q", servicesCount(len(servicesDedupe(blocked))))
	}
	// groups in their order, sorted by name inside
	if strings.Index(page, `id="g-social"`) > strings.Index(page, `id="g-gaming"`) || strings.Index(page, `id="g-gaming"`) > strings.Index(page, `id="g-other"`) {
		t.Error("groups out of order")
	}
	if strings.Contains(page, "data-load-error") {
		t.Error("load error with data")
	}
}

func servicesDedupe(ids []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func TestServicesPageEmpty(t *testing.T) {
	e := newEnv(t)
	e.login()
	page := settingsGetPage(t, e, "/services")
	settingsHas(t, page, "services", `data-saved="[]"`, "Kein Dienst ausgewählt</span>", `aria-label="Alle Dienste in Soziale Netzwerke sperren">Alle</button>`)
	if strings.Contains(page, " checked") {
		t.Error("a service is checked without a blocked one")
	}
}

func TestServicesPageAPIError(t *testing.T) {
	e := newEnv(t)
	e.login()
	settingsFailGet(e, "/api/services")
	page := settingsGetPage(t, e, "/services")
	settingsHas(t, page, "services", "data-load-error", "PK95 DNS antwortet nicht", "Die Datenbank antwortet nicht.")
	if strings.Contains(page, `data-form="services"`) {
		t.Error("services form without services")
	}
}

func TestServicesGrouping(t *testing.T) {
	list := []filter.Service{{ID: "b", Name: "beta", Group: "video"}, {ID: "a", Name: "Alpha", Group: "video"}, {ID: "x", Name: "Xeno", Group: "new-group"}}
	got := servicesGrouped(list, []string{"a"})
	if len(got) != 2 || got[0].Key != "video" || got[1].Key != "other" {
		t.Fatalf("groups %+v", got)
	}
	if v := got[0]; v.Services[0].ID != "a" || !v.Services[0].On || v.Services[1].On || v.On != 1 {
		t.Errorf("video %+v", v)
	}
	if got[1].Services[0].ID != "x" {
		t.Errorf("unknown group not under other: %+v", got[1])
	}
	for n, want := range map[int]string{0: "Kein Dienst ausgewählt", 1: "1 Dienst ausgewählt", 12: "12 Dienste ausgewählt"} {
		if got := servicesCount(n); got != want {
			t.Errorf("servicesCount(%d) = %q, want %q", n, got, want)
		}
	}
}
