package api

import (
	"fmt"
	"net/http"
	"strings"

	"pk95dns/internal/config"
)

// The page "Einstellungen": one panel per topic, each form saves only its own keys through
// PUT /api/settings (static/pages/settings.js), plus the standalone extra "Konto" (password
// change, POST /api/password). The state of the upstreams and the cache line come from
// /api/status; without it the forms are enough.

type settingsPage struct {
	Error     string
	S         config.Settings
	Modes     []settingsOption // Verteilung
	Blocking  []settingsOption // Antwort bei Blockierung
	Engines   []settingsEngine // SafeSearch
	CacheLine string           // "1.234 Einträge, 83 % der Anfragen aus dem Cache beantwortet."
	Upstreams []settingsHealth // "Zustand seit dem Start"
}

type settingsOption struct{ Value, Label string }

type settingsEngine struct {
	Key, Label string
	On         bool
}

// settingsHealth is one upstream since the start: a state word of site/bausteine/badges.html
// and the numbers.
type settingsHealth struct {
	Address, State, Tone, Detail, LastError string
}

var (
	settingsModes = []settingsOption{
		{config.ModeLoadBalance, "Lastverteilung (schnellere Upstreams öfter)"},
		{"parallel", "Parallel (alle fragen, schnellste Antwort gewinnt)"},
		{"sequential", "Der Reihe nach"},
	}
	settingsBlocking = []settingsOption{
		{config.BlockNullIP, "Null-Adresse (0.0.0.0 und ::)"},
		{"nxdomain", "Domain existiert nicht (NXDOMAIN)"},
		{"refused", "Anfrage ablehnen (REFUSED)"},
		{"custom_ip", "Eigene Adresse"},
	}
)

func init() {
	pageFuncs["settingsLines"] = func(list []string) string { return strings.Join(list, "\n") }
	pageLoaders["settings"] = func(a *API, r *http.Request) any {
		p := &settingsPage{Modes: settingsModes, Blocking: settingsBlocking}
		if p.Error = a.apiGet(r, "/api/settings", &p.S); p.Error != "" {
			return p
		}
		ss := p.S.SafeSearch
		p.Engines = []settingsEngine{
			{"google", "Google", ss.Google}, {"bing", "Bing", ss.Bing}, {"duckduckgo", "DuckDuckGo", ss.DuckDuckGo},
			{"youtube", "YouTube", ss.YouTube}, {"yandex", "Yandex", ss.Yandex}, {"pixabay", "Pixabay", ss.Pixabay},
		}
		var st statusJSON
		if a.apiGet(r, "/api/status", &st) != "" {
			return p
		}
		c := st.Cache
		p.CacheLine = formatInt(c.Entries) + " Einträge, " + settingsShare(c.Hits, c.Hits+c.Misses) + " der Anfragen aus dem Cache beantwortet."
		for _, u := range st.Upstreams {
			h := settingsHealth{Address: u.Address, LastError: u.LastError,
				Detail: formatInt(u.Queries) + " Anfragen · " + formatInt(u.Failures) + " Fehler · " + settingsMS(u.AvgMS)}
			switch {
			case u.OK:
				h.State, h.Tone = "Erreichbar", "pk-state--green"
			case u.Queries == 0 && u.LastError == "":
				h.State = "Unbekannt" // not asked yet: grey, no data
			default:
				h.State, h.Tone = "Fehler", "pk-state--red"
			}
			p.Upstreams = append(p.Upstreams, h)
		}
		return p
	}
}

// settingsShare is part of total in German percent: "0 %", "<0,1 %", "83,4 %".
func settingsShare(part, total int64) string {
	if total <= 0 || part <= 0 {
		return "0 %"
	}
	pct := float64(part) / float64(total) * 100
	if pct < 0.1 {
		return "<0,1 %"
	}
	return settingsDec(pct, 1) + " %"
}

// settingsMS is an answer time: "<0,1 ms", "4,2 ms", "38 ms", "1,25 s".
func settingsMS(ms float64) string {
	switch {
	case ms < 0.1:
		return "<0,1 ms"
	case ms < 10:
		return settingsDec(ms, 1) + " ms"
	case ms < 1000:
		return fmt.Sprintf("%.0f ms", ms)
	}
	return settingsDec(ms/1000, 2) + " s"
}

// settingsDec writes v with at most digits decimals, a decimal comma and no trailing zeros.
func settingsDec(v float64, digits int) string {
	s := fmt.Sprintf("%.*f", digits, v)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return strings.Replace(s, ".", ",", 1)
}
