package api

import (
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"pk95dns/internal/store"
)

// The page "Abfragen": the query log, newest first (Core: internal/modules/dnsserver/querylog).
// The filters live in the address (search, client, status), so reload and back keep them.
// "Mehr laden" asks this page for the rows before a query (before) and appends them; the quick
// rules of a row (block, allow, remove) and the live view are static/pages/log.js.

type logPage struct {
	Error                  string
	Search, Client, Status string
	Filters                []logFilter
	Rows                   []logRow
	Next                   int64 // the before of the next page, 0: nothing older
	LogOff                 bool  // the query log is switched off in the settings
}

type logFilter struct {
	Value, Label string
	On           bool
}

// logRow is a query with what its row offers.
type logRow struct {
	store.Query
	Own       string // the own rule for exactly this domain: "block", "allow" or ""
	Offer     string // the quick rule the row offers: "block", "allow" or ""
	Quickable bool   // a domain the quick rules accept
	Blocked   bool
}

// filtered: a filter is set (the empty state says so and offers the reset).
func (p *logPage) Filtered() bool { return p.Search != "" || p.Client != "" || p.Status != "all" }

// logPageSize is what the page loads at once, as before (50 rows, "Mehr laden" the next 50).
const logPageSize = "50"

// logFilters are the choices of "Status" (the API's groups, statusGroups).
var logFilters = []logFilter{{Value: "all", Label: "Alle Anfragen"}, {Value: "blocked", Label: "Blockiert"}, {Value: "country", Label: "Land blockiert"},
	{Value: "allowed", Label: "Erlaubt"}, {Value: "rewritten", Label: "Umgeschrieben"}, {Value: "failed", Label: "Fehlgeschlagen"}}

// logStatuses: the word of each status.
var logStatuses = map[string]string{
	"ok": "Weitergeleitet", "allowed": "Erlaubt", "blocked": "Blockiert", "blocked_service": "Dienst blockiert",
	"blocked_country": "Land blockiert", "safesearch": "SafeSearch", "rewrite": "Eigener Eintrag", "refused": "Abgelehnt", "error": "Fehler",
}

// logReasons: why a query got its status.
var logReasons = map[string]string{
	"list": "Liste", "custom": "Eigene Regel", "service": "Dienst", "safesearch": "SafeSearch", "record": "DNS-Eintrag", "zone": "Eigene Zone",
	"access": "Zugriff nicht erlaubt", "any": "ANY-Anfrage", "ratelimit": "Ratenlimit", "upstream": "Upstream nicht erreichbar", "country": "Länderfilter",
}

func logBlocked(status string) bool {
	return status == "blocked" || status == "blocked_service" || status == "blocked_country"
}

const logLabel = `[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?`

var (
	logDomain    = regexp.MustCompile(`^` + logLabel + `(?:\.` + logLabel + `)*$`)
	logQuickRule = regexp.MustCompile(`^(@@)?\|\|([A-Za-z0-9._-]+)\^$`)
)

// logQuickable follows the domain check of POST /api/rules/quick: queries for the root and
// names with spaces get no button that could only fail.
func logQuickable(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	return len(name) <= 253 && logDomain.MatchString(name)
}

// logOwnRules are the domains with an own rule of exactly the form the quick rules write.
func logOwnRules(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if m := logQuickRule.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			kind := "block"
			if m[1] != "" {
				kind = "allow"
			}
			out[strings.ToLower(m[2])] = kind
		}
	}
	return out
}

// logOffer is the quick rule a row offers (static/pages/log.js has the same).
func logOffer(quickable, blocked bool, own string) string {
	switch {
	case !quickable || own == "allow" && blocked:
		return ""
	case blocked || own == "block":
		return "allow"
	}
	return "block"
}

func init() {
	pageLoaders["log"] = func(a *API, r *http.Request) any {
		q := r.URL.Query()
		p := &logPage{Search: strings.TrimSpace(q.Get("search")), Client: strings.TrimSpace(q.Get("client")), Status: q.Get("status")}
		if _, ok := statusGroups[p.Status]; !ok || p.Status == "" {
			p.Status = "all"
		}
		for _, f := range logFilters {
			f.On = f.Value == p.Status
			p.Filters = append(p.Filters, f)
		}
		filter := url.Values{"limit": {logPageSize}}
		for key, v := range map[string]string{"search": p.Search, "client": p.Client} {
			if v != "" {
				filter.Set(key, v)
			}
		}
		if p.Status != "all" {
			filter.Set("status", p.Status)
		}
		if before, err := strconv.ParseInt(q.Get("before"), 10, 64); err == nil && before > 0 {
			filter.Set("before", strconv.FormatInt(before, 10))
		}
		var found querylogJSON
		if p.Error = a.apiGet(r, "/api/querylog?"+filter.Encode(), &found); p.Error != "" {
			return p
		}
		var rules rulesOut
		a.apiGet(r, "/api/rules", &rules) // without them no row has a rule to remove
		own := logOwnRules(rules.Text)
		var s struct {
			QuerylogEnabled *bool `json:"querylog_enabled"`
		}
		if a.apiGet(r, "/api/settings", &s) == "" && s.QuerylogEnabled != nil {
			p.LogOff = !*s.QuerylogEnabled
		}
		for _, item := range found.Items {
			row := logRow{Query: item, Own: own[item.Name], Quickable: logQuickable(item.Name), Blocked: logBlocked(item.Status)}
			row.Offer = logOffer(row.Quickable, row.Blocked, row.Own)
			p.Rows = append(p.Rows, row)
		}
		p.Next = found.NextBefore
		return p
	}

	pageFuncs["logStatus"] = func(s string) string {
		if l, ok := logStatuses[s]; ok {
			return l
		}
		return s
	}
	// logTone: the colour of a status (site/bausteine/badges.html): blocked and failed red,
	// refused yellow, allowed green, everything else (forwarded, own entry, SafeSearch) grey, as on
	// the page "Eigene Regeln"
	pageFuncs["logTone"] = func(s string) string {
		switch {
		case logBlocked(s) || s == "error":
			return "pk-state--red"
		case s == "refused":
			return "pk-state--yellow"
		case s == "allowed":
			return "pk-state--green"
		}
		return ""
	}
	// logWhy: reason, list and service of a status in one line (the country follows in the page)
	pageFuncs["logWhy"] = func(q store.Query) string {
		var parts []string
		if q.Reason != "" {
			if l, ok := logReasons[q.Reason]; ok {
				parts = append(parts, l)
			} else {
				parts = append(parts, q.Reason)
			}
		}
		for _, v := range []string{q.ListName, q.Service} {
			if v != "" {
				parts = append(parts, v)
			}
		}
		return strings.Join(parts, " · ")
	}
	// logTime: unix milliseconds as "15.12. 04:10:07" (the server's time zone; a space that
	// does not break, so the time stays on one line)
	// logTime: "23.12. 21:24:39"; the day is its own span, so it can give way on narrow tables
	pageFuncs["logTime"] = func(ms int64) template.HTML {
		t := time.UnixMilli(ms)
		return template.HTML(`<span class="dns-log-day">` + t.Format("02.01.") + "\u00a0</span>" + t.Format("15:04:05"))
	}
	pageFuncs["logDate"] = func(ms int64) string { return time.UnixMilli(ms).Format("02.01.2006, 15:04:05") }
	pageFuncs["logTook"] = logTook
	// logFlag: the flag of a country code as emoji, "" for LAN and unknown codes
	pageFuncs["logFlag"] = func(code string) string {
		code = strings.ToUpper(code)
		if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
			return ""
		}
		return string([]rune{0x1F1E6 + rune(code[0]-'A'), 0x1F1E6 + rune(code[1]-'A')})
	}
	// logLoaded: "50 Abfragen geladen"
	pageFuncs["logLoaded"] = func(n int) string {
		if n == 1 {
			return "1 Abfrage geladen"
		}
		return formatInt(n) + " Abfragen geladen"
	}
	pageFuncs["logRuleTip"] = logRuleTip
}

// logRuleTip names the own rule a row removes.
func logRuleTip(own string) string {
	if own == "allow" {
		return "Eigene Regel (erlaubt) entfernen"
	}
	return "Eigene Regel (blockiert) entfernen"
}

// logTook is the time of an answer: "<0,1 ms", "2,3 ms", "48 ms", "1,25 s".
func logTook(ms float64) string {
	dec := func(v float64, digits int) string {
		s := strconv.FormatFloat(v, 'f', digits, 64)
		if strings.Contains(s, ".") {
			s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
		}
		return strings.Replace(s, ".", ",", 1)
	}
	switch {
	case ms < 0.1:
		return "<0,1 ms"
	case ms < 10:
		return dec(ms, 1) + " ms"
	case ms < 1000:
		return strconv.FormatFloat(ms, 'f', 0, 64) + " ms"
	}
	return dec(ms/1000, 2) + " s"
}
