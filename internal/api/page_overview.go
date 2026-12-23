package api

import (
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"pk95dns/internal/stats"
	"pk95dns/internal/upstream"
)

// The page "Übersicht" (Core: internal/modules/dnsserver/overview.templ, site/seiten/uebersicht.html):
// problems on top with the way to the fix, the key figures, the queries over time, then the top
// lists. Protection is paused and switched on from the page head (static/pages/overview.js).
// The page refreshes itself every 10 s.

type overviewPage struct {
	Error  string
	Sub    string // "PK95 DNS 1.11.0 · DNS auf 0.0.0.0:53"
	Range  overviewRange
	Hours  int
	Notes  []overviewNote
	Guard  *overviewGuard // nil without /api/status
	Tiles  []overviewTile
	Stats  bool // the figures of the period are there
	Chart  overviewChart
	Empty  bool // no query in the period
	Tops   []overviewTop
	Wide   *overviewTop // the upstreams, over the whole width
	Period string       // "24 Std."
}

// overviewRange is the switcher of the period (partials.html "range").
type overviewRange struct {
	Label, Param string
	Items        []overviewRangeItem
}

type overviewRangeItem struct {
	Value, Label string
	On           bool
}

// overviewPeriods are the periods of the overview and the countries, in hours.
var overviewPeriods = []struct {
	Hours int
	Label string
}{{24, "24 Std."}, {168, "7 Tage"}, {720, "30 Tage"}}

// overviewHours reads ?hours=; anything else is a day.
func overviewHours(r *http.Request) int {
	h, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	for _, p := range overviewPeriods {
		if p.Hours == h {
			return h
		}
	}
	return 24
}

func overviewRangeOf(hours int) overviewRange {
	rg := overviewRange{Label: "Zeitraum", Param: "hours"}
	for _, p := range overviewPeriods {
		rg.Items = append(rg.Items, overviewRangeItem{Value: strconv.Itoa(p.Hours), Label: p.Label, On: p.Hours == hours})
	}
	return rg
}

func overviewPeriodLabel(hours int) string {
	for _, p := range overviewPeriods {
		if p.Hours == hours {
			return p.Label
		}
	}
	return overviewPeriods[0].Label
}

// overviewNote is a problem with its fix (pk-note): Tone red or yellow.
type overviewNote struct {
	Key, Title, Text, Tone, Href, Button string
	Lines                                []overviewNoteLine
}

type overviewNoteLine struct{ Address, Error string }

// overviewGuard is the protection: on, paused until a time, or off.
type overviewGuard struct {
	State  string // on, paused, off
	Until  string // the end of a pause, "14:30" or "24.12., 14:30"
	Pauses []overviewPause
}

type overviewPause struct {
	Minutes int
	Label   string
}

// overviewPauses in minutes, 0 = until somebody switches it on (POST /api/protection).
var overviewPauses = []overviewPause{{1, "1 Minute"}, {10, "10 Minuten"}, {60, "1 Stunde"}, {480, "8 Stunden"}, {1440, "24 Stunden"},
	{0, "Bis zum Einschalten"}}

// overviewTile is a key figure that leads to its page (pk-tile).
type overviewTile struct {
	Key, Href, Icon, Tone, Value, Label, Detail string
}

// overviewChart is what pk95-ui.js draws from data-pk-chart (site/bausteine/diagramme.html).
// html/template writes it as JSON with < escaped.
type overviewChart struct {
	Type       string                `json:"type"`
	Label      string                `json:"label"`
	LabelsName string                `json:"labelsName"`
	Labels     []string              `json:"labels"`
	Series     []overviewChartSeries `json:"series"`
	Extra      *overviewChartExtra   `json:"extra,omitempty"`
}

type overviewChartSeries struct {
	Name   string  `json:"name"`
	Color  string  `json:"color"`
	Values []int64 `json:"values"`
}

type overviewChartExtra struct {
	Name   string  `json:"name"`
	Values []int64 `json:"values"`
}

// overviewTop is one of the top lists (pk-rank); Red: the bars of what was blocked.
type overviewTop struct {
	Key, Title, Empty string
	Red               bool
	Rows              []overviewTopRow
	Foot, More, Href  string
}

type overviewTopRow struct {
	Label, Sub, Note, Href, Badge string
	Count                         int64
	Width                         float64 // per cent of the biggest
}

func init() {
	pageLoaders["overview"] = func(a *API, r *http.Request) any { return a.overviewData(r) }
	pageFuncs["overviewMod"] = func(i int) int { return i % 2 }
	pageFuncs["overviewWidth"] = func(w float64) string { return strconv.FormatFloat(w, 'f', -1, 64) }
}

func (a *API) overviewData(r *http.Request) *overviewPage {
	hours := overviewHours(r)
	p := &overviewPage{Hours: hours, Range: overviewRangeOf(hours), Period: overviewPeriodLabel(hours)}
	var st statusJSON
	if p.Error = a.apiGet(r, "/api/status", &st); p.Error == "" {
		p.status(st, a.d.Now())
	}
	var sum stats.Summary
	if msg := a.apiGet(r, "/api/stats?hours="+strconv.Itoa(hours), &sum); msg != "" {
		if p.Error == "" {
			p.Error = msg
		}
		return p
	}
	// the badges of the countries: the filter as it is stored (no error: no badges)
	var g geoOut
	if a.apiGet(r, "/api/geo", &g) != "" {
		g = geoOut{Mode: "off"}
	}
	p.Stats = true
	p.Empty = len(sum.Series) == 0 || sum.Totals.Queries == 0
	p.tiles(sum, g)
	p.Chart = overviewChartOf(sum)
	p.tops(sum, g)
	return p
}

// status: the sub line, the problems and the protection.
func (p *overviewPage) status(st statusJSON, now time.Time) {
	listen := st.DNS.Listen
	if listen == "" {
		listen = "–"
	}
	p.Sub = "PK95 DNS " + st.Version + " · DNS auf " + listen
	if st.DNS.Error != "" {
		p.Notes = append(p.Notes, overviewNote{Key: "not-listening", Tone: "red", Title: "Der DNS-Server läuft nicht",
			Text: st.DNS.Error + ". Port 53 ist wahrscheinlich schon belegt, etwa durch systemd-resolved. PK95 DNS versucht es alle 30 Sekunden erneut.",
			Href: "", Button: "Neu laden"})
	}
	var failing []upstream.Health
	for _, u := range st.Upstreams {
		// a server just added and never asked is no failure
		if !u.OK && (u.Queries > 0 || u.LastError != "") {
			failing = append(failing, u)
		}
	}
	if len(failing) > 0 {
		n := overviewNote{Key: "upstreams", Tone: "yellow", Title: "Upstream nicht erreichbar", Href: "/settings", Button: "Upstreams prüfen"}
		if len(failing) == len(st.Upstreams) {
			n.Tone, n.Title = "red", "Kein Upstream erreichbar"
		}
		for _, u := range failing {
			n.Lines = append(n.Lines, overviewNoteLine{Address: u.Address, Error: u.LastError})
		}
		p.Notes = append(p.Notes, n)
	}

	g := &overviewGuard{State: "off", Pauses: overviewPauses}
	switch until := st.Protection.PausedUntil; {
	case until > now.UnixMilli():
		g.State, g.Until = "paused", overviewClock(until, now)
	case st.Protection.Enabled:
		g.State = "on"
	}
	p.Guard = g
	t := overviewTile{Key: "protection", Href: "/lists", Icon: "shield"}
	switch g.State {
	case "on":
		t.Tone, t.Value, t.Label = "green", "Aktiv", "Schutz"
		t.Detail = formatInt(st.Rules.ListRules+st.Rules.CustomRules) + " Regeln aus " + overviewPlural(st.Rules.Lists, "Liste", "Listen") + " und eigenen Regeln"
	case "paused":
		t.Value, t.Label = "Pausiert bis "+g.Until, "Schutz"
		t.Detail = "Nichts wird blockiert. Eigene DNS-Einträge gelten weiter."
	default:
		t.Value, t.Label = "Ausgeschaltet", "Schutz"
		t.Detail = "Nichts wird blockiert. Eigene DNS-Einträge gelten weiter."
	}
	p.Tiles = append(p.Tiles, t)
}

// tiles: the totals of the period, each leading to its page.
func (p *overviewPage) tiles(s stats.Summary, g geoOut) {
	t := s.Totals
	answer := overviewMS(t.AvgMS)
	if t.Queries == 0 {
		answer = "–"
	}
	blocked := overviewPct(t.BlockedPct) + " aller Anfragen"
	if t.Services > 0 {
		blocked += " · " + formatInt(t.Services) + " × Dienste"
	}
	p.Tiles = append(p.Tiles,
		overviewTile{Key: "queries", Href: "/log", Icon: "signal", Value: overviewCompact(t.Queries), Label: "Anfragen", Detail: "in " + p.Period},
		overviewTile{Key: "blocked", Href: overviewLogLink("status", "blocked"), Icon: "shield", Tone: "red", Value: overviewCompact(t.Blocked), Label: "Blockiert", Detail: blocked},
		overviewTile{Key: "cached", Href: "/settings", Icon: "box", Value: overviewShare(t.Cached, t.Queries), Label: "Aus dem Cache", Detail: formatInt(t.Cached) + " Antworten"},
		overviewTile{Key: "answer", Href: "/settings", Icon: "clock", Value: answer, Label: "Antwortzeit", Detail: "im Schnitt"},
		// what PK95 DNS answers itself: own records and SafeSearch; services count as blocked
		overviewTile{Key: "local", Href: "/records", Icon: "list", Value: overviewCompact(t.Local + t.SafeSearch), Label: "Eigene Antworten",
			Detail: formatInt(t.Local) + " DNS-Einträge · " + formatInt(t.SafeSearch) + " SafeSearch"},
	)
	// the country filter only counts when it is on or stopped something
	if t.CountryBlocked > 0 || g.Mode != "off" {
		p.Tiles = append(p.Tiles, overviewTile{Key: "country", Href: overviewLogLink("status", "country"), Icon: "globe", Tone: "red",
			Value: overviewCompact(t.CountryBlocked), Label: "Land blockiert", Detail: "Länderfilter: " + countriesModeLine(g.Mode, len(g.Countries))})
	}
}

// overviewChartOf: the queries per hour or day, stacked from below: cache (green), upstream (blue),
// blocked (red). pk95-ui.js stacks green, blue, red, so red never touches green.
func overviewChartOf(s stats.Summary) overviewChart {
	daily := s.Granularity == "day"
	c := overviewChart{Type: "bars", Label: "Anfragen im Zeitverlauf: vom Upstream, aus dem Cache und blockiert", LabelsName: "Zeit"}
	cached := overviewChartSeries{Name: "Aus dem Cache", Color: "green"}
	up := overviewChartSeries{Name: "Vom Upstream", Color: "blue"}
	blocked := overviewChartSeries{Name: "Blockiert", Color: "red"}
	all := &overviewChartExtra{Name: "Alle Anfragen"}
	for _, b := range s.Series {
		// no part may become negative: blocked ≤ all, cached ≤ the rest
		q := max(0, b.Queries)
		bl := max(0, min(q, b.Blocked))
		ca := max(0, min(q-bl, b.Cached))
		at := time.UnixMilli(b.T)
		label := at.Format("15:04")
		switch {
		case daily:
			label = at.Format("02.01.2006")
		case s.Hours > 24:
			label = at.Format("02.01. 15:04")
		}
		c.Labels = append(c.Labels, label)
		cached.Values = append(cached.Values, ca)
		up.Values = append(up.Values, q-bl-ca)
		blocked.Values = append(blocked.Values, bl)
		all.Values = append(all.Values, q)
	}
	c.Series = []overviewChartSeries{cached, up, blocked}
	c.Extra = all
	return c
}

// overviewTopCount is how many rows a top list shows.
const overviewTopCount = 20

// tops: the top lists in pairs, let through on the left and blocked on the right.
func (p *overviewPage) tops(s stats.Summary, g geoOut) {
	domains := func(list []stats.NameCount, status string) []overviewTopRow {
		var rows []overviewTopRow
		for _, d := range list {
			rows = append(rows, overviewTopRow{Label: d.Name, Count: d.Count, Href: overviewLogLink("search", d.Name, "status", status)})
		}
		return rows
	}
	p.Tops = append(p.Tops,
		overviewTop{Key: "domains-allowed", Title: "Häufigste Domains erlaubt", Empty: "Noch keine Anfragen", Rows: domains(s.TopAllowed, "allowed")},
		overviewTop{Key: "domains-blocked", Title: "Häufigste Domains blockiert", Empty: "Noch nichts blockiert", Red: true, Rows: domains(s.TopBlocked, "blocked")},
	)

	// countries: the count of the allowed includes answers the country filter stopped afterwards
	country := func(c stats.CountryCount, count int64) overviewTopRow {
		return overviewTopRow{Label: countriesLabel(c.Code), Count: count, Href: "/countries", Badge: countriesBadge(strings.ToUpper(c.Code), g.Mode, g.Countries)}
	}
	left := overviewTop{Key: "countries-allowed", Title: "Häufigste Länder erlaubt", Empty: "Noch keine Anfragen"}
	for _, c := range overviewBiggest(s.TopCountriesAllowed, func(c stats.CountryCount) int64 { return max(0, c.Count-c.Blocked) }) {
		left.Rows = append(left.Rows, country(c, max(0, c.Count-c.Blocked)))
	}
	right := overviewTop{Key: "countries-blocked", Title: "Häufigste Länder blockiert", Empty: "Noch nichts blockiert", Red: true,
		Foot: "Länderfilter: " + countriesModeLine(g.Mode, len(g.Countries)), More: "Alle Länder", Href: "/countries"}
	for _, c := range overviewBiggest(s.TopCountriesBlocked, func(c stats.CountryCount) int64 { return c.ListBlocked + c.Blocked }) {
		right.Rows = append(right.Rows, country(c, c.ListBlocked+c.Blocked))
	}
	p.Tops = append(p.Tops, left, right)

	client := func(c stats.ClientCount, count int64, note string, filters ...string) overviewTopRow {
		r := overviewTopRow{Label: c.IP, Count: count, Note: note, Href: overviewLogLink(append([]string{"client", c.IP}, filters...)...)}
		if c.Name != "" {
			r.Label, r.Sub = c.Name, c.IP
		}
		return r
	}
	left = overviewTop{Key: "clients-allowed", Title: "Clients mit den meisten erlaubten Anfragen", Empty: "Noch keine Anfragen"}
	for _, c := range s.TopClientsAllowed {
		left.Rows = append(left.Rows, client(c, max(0, c.Count-c.Blocked), formatInt(c.Blocked)+" blockiert"))
	}
	right = overviewTop{Key: "clients-blocked", Title: "Clients mit den meisten Blockierungen", Empty: "Noch nichts blockiert", Red: true}
	for _, c := range s.TopClientsBlocked {
		right.Rows = append(right.Rows, client(c, c.Blocked, "von "+formatInt(c.Count)+" Anfragen", "status", "blocked"))
	}
	p.Tops = append(p.Tops, left, right)

	wide := overviewTop{Key: "upstreams", Title: "Upstreams", Empty: "Noch keine Anfragen"}
	for _, u := range s.TopUpstreams {
		wide.Rows = append(wide.Rows, overviewTopRow{Label: u.Address, Count: u.Count, Note: overviewMS(u.AvgMS)})
	}
	p.Wide = &wide
	for i := range p.Tops {
		overviewWidths(p.Tops[i].Rows)
	}
	overviewWidths(p.Wide.Rows)
}

// overviewBiggest sorts a list by count, drops what does not count and keeps the first 20.
func overviewBiggest[T any](list []T, count func(T) int64) []T {
	out := slices.DeleteFunc(slices.Clone(list), func(v T) bool { return count(v) <= 0 })
	slices.SortStableFunc(out, func(a, b T) int { return int(min(1, max(-1, count(b)-count(a)))) })
	return out[:min(overviewTopCount, len(out))]
}

// overviewWidths: the longest bar is 100 %.
func overviewWidths(rows []overviewTopRow) {
	most := int64(1)
	for _, r := range rows {
		most = max(most, r.Count)
	}
	for i := range rows {
		rows[i].Width = math.Round(float64(rows[i].Count)/float64(most)*1000) / 10
	}
}

// overviewLogLink is the query log with filters: key, value, key, value …
func overviewLogLink(filters ...string) string {
	q := url.Values{}
	for i := 0; i+1 < len(filters); i += 2 {
		q.Set(filters[i], filters[i+1])
	}
	if len(q) == 0 {
		return "/log"
	}
	return "/log?" + q.Encode()
}

// ---- formats -----------------------------------------------------------------------------------

// overviewDec writes a number with at most digits decimals, the German way ("1,5", "12").
func overviewDec(v float64, digits int) string {
	scale := math.Pow(10, float64(digits))
	s := strconv.FormatFloat(math.Round(v*scale)/scale, 'f', digits, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	whole, frac, _ := strings.Cut(s, ".")
	n, _ := strconv.ParseInt(whole, 10, 64)
	out := formatInt(n)
	if frac != "" {
		out += "," + frac
	}
	return out
}

// overviewCompact: "1.234", "12,3 Tsd.", "1,2 Mio.".
func overviewCompact(n int64) string {
	switch {
	case n >= 1e6:
		return overviewDec(float64(n)/1e6, 1) + " Mio."
	case n >= 10000:
		return overviewDec(float64(n)/1e3, 1) + " Tsd."
	}
	return formatInt(n)
}

// overviewPct writes a share; a very small one does not become 0.
func overviewPct(p float64) string {
	switch {
	case p <= 0:
		return "0 %"
	case p < 0.1:
		return "<0,1 %"
	}
	return overviewDec(p, 1) + " %"
}

func overviewShare(part, all int64) string {
	if all <= 0 {
		return overviewPct(0)
	}
	return overviewPct(float64(part) / float64(all) * 100)
}

// overviewMS: "<0,1 ms", "6,5 ms", "120 ms", "1,25 s".
func overviewMS(ms float64) string {
	switch {
	case ms < 0.1:
		return "<0,1 ms"
	case ms < 10:
		return overviewDec(ms, 1) + " ms"
	case ms < 1000:
		return strconv.Itoa(int(math.Round(ms))) + " ms"
	}
	return overviewDec(ms/1000, 2) + " s"
}

func overviewPlural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return formatInt(n) + " " + many
}

// overviewClock is a time of the next day or so: only the time when it is today.
func overviewClock(ms int64, now time.Time) string {
	at := time.UnixMilli(ms)
	if at.Format(time.DateOnly) == now.In(at.Location()).Format(time.DateOnly) {
		return at.Format("15:04")
	}
	return at.Format("02.01., 15:04")
}
