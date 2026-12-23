package api

import (
	"html/template"
	"net/http"
)

// The page "Eigene Regeln": the own rules as one text (PUT /api/rules replaces all of it, so
// there is no form without the stored text), the lines the app ignores, a check of what would
// happen to a domain, with blocking or allowing it right there, and the syntax
// (static/pages/rules.js).

type rulesPage struct {
	Error string
	rulesOut
	Types  []string    // query types of the check
	Syntax [][2]string // a rule and what it means
}

var rulesSyntax = [][2]string{
	{"||example.com^", "Blockiert example.com und alle Subdomains"},
	{"example.com", "Blockiert genau example.com (auch |example.com^)"},
	{"*.example.com", "Blockiert alle Subdomains, nicht example.com selbst"},
	{"@@||example.com^", "Erlaubt example.com und alle Subdomains (@@ vor jeder Form erlaubt statt zu blockieren)"},
	{"||ads*.example.com^", "* steht für beliebige Zeichen im Namen"},
	{`/^ad[0-9]+\./`, "Regulärer Ausdruck (RE2) auf den Namen, mit @@ davor erlaubt er"},
	{"0.0.0.0 tracker.example.com", "Hosts-Schreibweise: blockiert genau diese Namen (auch 127.0.0.1, ::, ::1)"},
	{"192.0.2.5 nas.muster.internal", "Hosts-Schreibweise mit anderer Adresse: antwortet mit dieser Adresse"},
	{"||example.com^$important", "Gilt auch gegen Erlaubnisregeln"},
	{"||example.com^$dnstype=AAAA|HTTPS", "Nur für diese Abfragetypen (~AAAA schließt einen Typ aus)"},
	{"! Kommentar", "Kommentar, ebenso # am Zeilenanfang und leere Zeilen"},
}

// rulesPlural: "1 Regel", "1.234 Regeln".
func rulesPlural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return formatInt(n) + " " + many
}

func init() {
	pageFuncs["rulesPlural"] = rulesPlural
	pageFuncs["rulesBreak"] = func(s string) template.HTML { return breakable(s, ".^$|=/") }
	pageLoaders["rules"] = func(a *API, r *http.Request) any {
		p := &rulesPage{Types: []string{"A", "AAAA", "CNAME", "HTTPS", "MX", "TXT", "PTR", "SRV"}, Syntax: rulesSyntax}
		p.Error = a.apiGet(r, "/api/rules", &p.rulesOut)
		return p
	}
}
