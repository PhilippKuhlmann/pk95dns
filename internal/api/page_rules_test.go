package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestRulesPageEmpty(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := page(t, e, "/rules")
	contains(t, body,
		"<h1>Eigene Regeln</h1>", "0 Regeln aktiv", `src="/static/pages/rules.js?v=1.2.3"`,
		`data-form="rules"`, `name="text"`, `data-error="text"`, "Strg/⌘ + S speichert", "Speichern", `data-rules-unsaved`,
		"Domain prüfen", `data-check-form`, `name="client"`, `<option value="HTTPS">HTTPS</option>`,
		"Schreibweise", "Hosts-Schreibweise", "Punycode")
	lacks(t, body, "data-load-error", "data-rules-invalid")
}

func TestRulesPageWithData(t *testing.T) {
	e := newEnv(t)
	e.login()
	text := "\n||ads.example.com^\n@@||ok.example.com^\n||tracker.example.com^$foo\n<b>"
	expect(t, e.do("PUT", "/api/rules", map[string]string{"text": text}), http.StatusOK)
	body := page(t, e, "/rules")
	// the text stays exactly as stored (escaped, with its first empty line)
	contains(t, body, ">\n\n||ads.example.com^\n@@||ok.example.com^\n||tracker.example.com^$foo\n&lt;b&gt;</textarea>")
	contains(t, body, "2 Regeln aktiv", "data-rules-invalid", "2 Zeilen werden ignoriert", "Zeile 4:", "Zeile 5:")
	lacks(t, body, "data-load-error")

	expect(t, e.do("PUT", "/api/rules", map[string]string{"text": "||ads.example.com^"}), http.StatusOK)
	contains(t, page(t, e, "/rules"), "1 Regel aktiv")
}

func TestRulesPageAPIError(t *testing.T) {
	e := newEnv(t)
	e.login()
	failAPI(e, "/api/rules")
	body := page(t, e, "/rules")
	contains(t, body, "data-load-error", "Die Datenbank antwortet nicht.", "Die eigenen Regeln konnten nicht geladen werden.",
		"Domain prüfen") // the check works without the stored rules
	// PUT /api/rules replaces everything: no form without the stored text
	lacks(t, body, `data-form="rules"`, `name="text"`)
	if strings.Contains(body, "Regeln aktiv") {
		t.Error("a rule count without rules")
	}
}
