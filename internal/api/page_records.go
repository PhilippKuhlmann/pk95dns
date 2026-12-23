package api

import (
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"pk95dns/internal/config"
	"pk95dns/internal/records"
)

// The page "DNS-Einträge": own zones (add, edit, switch, remove), the conditional forwarding
// (shown only, the settings change it) and the records with their filters zone, type and
// search (?zone=, ?type=, ?q=), adding, editing, switching and deleting them
// (static/pages/records.js).

type recordsPage struct {
	Error      string
	Zones      []records.Zone
	Rows       []records.Record
	Forwards   []config.Conditional
	ForwardsOK bool   // false: the settings did not answer, the section is left out
	Zone       string // filter: "" all, "0" single records, else a zone id
	Type       string // filter: "" all, else a record type
	Q          string // filter: name or value contains
	Types      []string
}

// recordsPrivate are names the public DNS never has (RFC 6761, 6762, 8375 and usual ones in a LAN).
var recordsPrivate = []string{"lan", "home", "internal", "local", "localdomain", "home.arpa", "test", "example", "invalid",
	"intranet", "corp", "private", "in-addr.arpa", "ip6.arpa"}

// Filtered: a filter is set.
func (p *recordsPage) Filtered() bool { return p.Zone != "" || p.Type != "" || p.Q != "" }

// ZoneLabel is the zone of a record: "Einzeleintrag" or the zone's name.
func (p *recordsPage) ZoneLabel(id int64) string {
	if id == 0 {
		return "Einzeleintrag"
	}
	for _, z := range p.Zones {
		if z.ID == id {
			return z.Name
		}
	}
	return "#" + strconv.FormatInt(id, 10)
}

// ZoneOn: the zone filter shows the zone id.
func (p *recordsPage) ZoneOn(id int64) bool { return p.Zone == strconv.FormatInt(id, 10) }

// PublicZone says that a zone hides names of the public DNS from the network.
func (p *recordsPage) PublicZone(name string) bool { return recordsPublic(name) }

func recordsPublic(name string) bool {
	name = strings.TrimRight(strings.ToLower(strings.TrimSpace(name)), ".")
	return name != "" && !slices.ContainsFunc(recordsPrivate, func(s string) bool { return name == s || strings.HasSuffix(name, "."+s) })
}

// ZoneLink is the address of the page filtered to one zone (type and search stay).
func (p *recordsPage) ZoneLink(id int64) string {
	q := url.Values{"zone": {strconv.FormatInt(id, 10)}}
	if p.Type != "" {
		q.Set("type", p.Type)
	}
	if p.Q != "" {
		q.Set("q", p.Q)
	}
	return "/records?" + q.Encode()
}

// breakable escapes s and lets it wrap only after one of the characters in after (host names,
// addresses and rules have no spaces).
func breakable(s, after string) template.HTML {
	var b strings.Builder
	for _, r := range s {
		b.WriteString(template.HTMLEscapeString(string(r)))
		if strings.ContainsRune(after, r) {
			b.WriteString("<wbr>")
		}
	}
	return template.HTML(b.String())
}

// recordsShort cuts a long value (a TXT record) to most characters; the tooltip shows all of it.
func recordsShort(s string, most int) string {
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) <= most {
		return s
	}
	r := []rune(s)
	return strings.TrimRight(string(r[:most]), " ") + " …"
}

func init() {
	pageFuncs["recordsBreak"] = func(s string) template.HTML { return breakable(s, ".:") }
	pageFuncs["recordsShort"] = recordsShort
	pageLoaders["records"] = func(a *API, r *http.Request) any {
		in := r.URL.Query()
		p := &recordsPage{Types: records.Types, Q: strings.TrimSpace(in.Get("q"))}
		if t := in.Get("type"); slices.Contains(records.Types, t) {
			p.Type = t
		}
		if z := in.Get("zone"); z != "" {
			if _, err := strconv.ParseUint(z, 10, 63); err == nil {
				p.Zone = z
			}
		}
		if p.Error = a.apiGet(r, "/api/zones", &p.Zones); p.Error != "" {
			p.Zones = nil
		}
		q := url.Values{}
		for k, v := range map[string]string{"zone_id": p.Zone, "type": p.Type, "q": p.Q} {
			if v != "" {
				q.Set(k, v)
			}
		}
		path := "/api/records"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		if msg := a.apiGet(r, path, &p.Rows); msg != "" {
			p.Rows = nil
			if p.Error == "" {
				p.Error = msg
			}
		}
		// the conditional forwarding: a failure only leaves the section out
		var s config.Settings
		if a.apiGet(r, "/api/settings", &s) == "" {
			p.Forwards, p.ForwardsOK = s.Conditional, true
		}
		return p
	}
}
