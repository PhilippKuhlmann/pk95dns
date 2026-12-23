package api

import (
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"pk95dns/internal/geo"
	"pk95dns/internal/stats"
)

// The page "Länder" (Core: internal/modules/dnsserver/countries.templ): where the queries go, let
// through or blocked, with search, period and "Nur geblockte" (?q=, ?hours=, ?geblockt=1); the
// switch "Länder geblockter Domains ermitteln"; below it the optional country filter. The
// countries of the filter are checked in the table; static/pages/countries.js keeps the choice
// until "Speichern" and saves it with PUT /api/geo.

type countriesPage struct {
	Error          string
	Loading        bool // the country database still loads
	Range          overviewRange
	Hours          int
	Q              string
	OnlyBlocked    bool
	Rows           []countriesRow
	Shown          int // rows the search and "Nur geblockte" leave
	FilterColumn   bool
	Unknown        int64
	UnknownBlocked int64
	Count          string // "12 Länder"

	Geo        countriesGeo // the stored filter, for countries.js
	ShowFilter bool
	ModeLine   string // the stored filter in words
	Modes      []overviewRangeItem
	Cut        int // countries with queries that "allow" would cut off
	Add        []countriesOption
	Source     string // the database, its licence asks for that
	DBDate     string // "01.12.2026"
}

// countriesGeo is the stored filter as countries.js reads it.
type countriesGeo struct {
	Mode           string   `json:"mode"`
	Countries      []string `json:"countries"`
	ResolveBlocked bool     `json:"resolve_blocked"`
}

type countriesRow struct {
	Code, Name, Flag, Search                             string
	Passed, ListBlocked, FilterBlocked, Blocked, Removed int64
	PassedWidth, BlockedWidth                            float64 // per cent of the biggest total
	Selected, Cut, Hidden                                bool
	FilterColumn                                         bool // the column "Länderfilter" shows
	Badge                                                string
}

type countriesOption struct{ Code, Name, Label string }

var countriesModes = []struct{ Value, Label string }{
	{"off", "Aus"}, {"block", "Ausgewählte Länder blockieren"}, {"allow", "Nur ausgewählte Länder erlauben"}}

func init() {
	pageLoaders["countries"] = func(a *API, r *http.Request) any { return a.countriesData(r) }
	// the row countries.js copies for a country without queries
	pageFuncs["countriesBlankRow"] = func() countriesRow { return countriesRow{Code: "XX", Name: "", Search: ""} }
}

func (a *API) countriesData(r *http.Request) *countriesPage {
	hours := overviewHours(r)
	q := r.URL.Query()
	p := &countriesPage{Hours: hours, Range: overviewRangeOf(hours), Q: strings.TrimSpace(q.Get("q")), OnlyBlocked: q.Get("geblockt") == "1"}
	var g geoOut
	if p.Error = a.apiGet(r, "/api/geo", &g); p.Error != "" {
		return p
	}
	var list stats.Countries
	if p.Error = a.apiGet(r, "/api/countries?hours="+strconv.Itoa(hours), &list); p.Error != "" {
		return p
	}
	mode := g.Mode
	if !slices.ContainsFunc(countriesModes, func(m struct{ Value, Label string }) bool { return m.Value == mode }) {
		mode = "off"
	}
	chosen := []string{}
	for _, c := range g.Countries {
		chosen = append(chosen, strings.ToUpper(c))
	}
	p.Loading = !g.Available
	p.Geo = countriesGeo{Mode: mode, Countries: chosen, ResolveBlocked: g.ResolveBlocked}
	p.ShowFilter = mode != "off"
	p.ModeLine = countriesModeLine(mode, len(chosen))
	for _, m := range countriesModes {
		p.Modes = append(p.Modes, overviewRangeItem{Value: m.Value, Label: m.Label, On: m.Value == mode})
	}
	p.Unknown, p.UnknownBlocked = list.Unknown, list.UnknownBlocked
	p.rows(list, mode, chosen)
	p.Source = strings.TrimSpace(strings.ReplaceAll(g.Attribution, "(https://db-ip.com)", ""))
	if p.Source == "" {
		p.Source = "IP-Geolocation by DB-IP"
	}
	if at, err := time.Parse(time.DateOnly, g.DBDate[:min(10, len(g.DBDate))]); err == nil {
		p.DBDate = at.Format("02.01.2006")
	}
	return p
}

// rows: every country of the period, the most queries first, plus the chosen ones nobody asked
// for, so they can be taken out again.
func (p *countriesPage) rows(list stats.Countries, mode string, chosen []string) {
	all := slices.Clone(list.Countries)
	for _, code := range chosen {
		if !slices.ContainsFunc(all, func(c stats.CountryDetail) bool { return strings.EqualFold(c.Code, code) }) {
			all = append(all, stats.CountryDetail{CountryCount: stats.CountryCount{Code: code}})
		}
	}
	needle := strings.ToLower(p.Q)
	var most int64
	have := map[string]bool{}
	for _, c := range all {
		code := strings.ToUpper(c.Code)
		if code == "" || have[code] {
			continue
		}
		have[code] = true
		r := countriesRow{Code: code, Name: countriesName(code), Flag: countriesFlag(code),
			Passed: max(0, c.Count), ListBlocked: max(0, c.ListBlocked), FilterBlocked: max(0, c.Blocked), Removed: max(0, c.Removed)}
		r.Blocked = r.ListBlocked + r.FilterBlocked
		r.Search = strings.ToLower(code + " " + r.Name)
		r.Selected = slices.Contains(chosen, code)
		r.Badge = countriesBadge(code, mode, chosen)
		r.Cut = mode == "allow" && r.Passed > 0 && !r.Selected
		r.Hidden = needle != "" && !strings.Contains(r.Search, needle) || p.OnlyBlocked && r.Blocked == 0
		p.FilterColumn = p.FilterColumn || r.FilterBlocked > 0
		most = max(most, r.Passed+r.Blocked)
		p.Rows = append(p.Rows, r)
	}
	slices.SortStableFunc(p.Rows, func(a, b countriesRow) int {
		if d := (b.Passed + b.Blocked) - (a.Passed + a.Blocked); d != 0 {
			return int(min(1, max(-1, d)))
		}
		return strings.Compare(a.Code, b.Code)
	})
	p.FilterColumn = p.FilterColumn || mode != "off"
	for i := range p.Rows {
		r := &p.Rows[i]
		if most > 0 {
			r.PassedWidth = math.Round(float64(r.Passed)/float64(most)*1000) / 10
			r.BlockedWidth = math.Round(float64(r.Blocked)/float64(most)*1000) / 10
		}
		r.FilterColumn = p.FilterColumn
		if !r.Hidden {
			p.Shown++
		}
		if r.Cut {
			p.Cut++
		}
	}
	p.Count = countriesLands(len(p.Rows))
	// "Land ohne Anfragen hinzufügen": the known countries that are not in the table
	for code, name := range countriesNames {
		if !have[code] && geo.Valid(code) {
			p.Add = append(p.Add, countriesOption{Code: code, Name: name, Label: countriesLabel(code)})
		}
	}
	slices.SortFunc(p.Add, func(a, b countriesOption) int { return strings.Compare(countriesFold(a.Name), countriesFold(b.Name)) })
}

// countriesLands: "1 Land", "12 Länder".
func countriesLands(n int) string {
	if n == 1 {
		return "1 Land"
	}
	return formatInt(n) + " Länder"
}

// countriesModeLine is the filter in words: "aus", "blockiert 3 Länder", "erlaubt nur 5 Länder".
func countriesModeLine(mode string, n int) string {
	switch mode {
	case "block":
		return "blockiert " + countriesLands(n)
	case "allow":
		return "erlaubt nur " + countriesLands(n)
	}
	return "aus"
}

// countriesBadge says what the filter does to a country, "" = nothing.
func countriesBadge(code, mode string, chosen []string) string {
	listed := slices.ContainsFunc(chosen, func(c string) bool { return strings.EqualFold(c, code) })
	switch {
	case mode == "block" && listed:
		return "blockiert"
	case mode == "allow" && !listed && code != "":
		return "nicht erlaubt"
	}
	return ""
}

// countriesName is the German name. "" is unknown, LAN the local network, an unknown code stays the code.
func countriesName(code string) string {
	switch code {
	case "":
		return "Unbekannt"
	case "LAN":
		return "Lokales Netz"
	}
	if n, ok := countriesNames[strings.ToUpper(code)]; ok {
		return n
	}
	return code
}

// countriesFlag is the flag as emoji. It only decorates: the name always stands next to it.
func countriesFlag(code string) string {
	code = strings.ToUpper(code)
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' || code == "EU" || code == "AP" {
		return ""
	}
	const first = 0x1F1E6 // regional indicator A
	return string([]rune{first + rune(code[0]-'A'), first + rune(code[1]-'A')})
}

// countriesLabel is flag and name: "🇩🇪 Deutschland".
func countriesLabel(code string) string {
	return strings.TrimSpace(countriesFlag(code) + " " + countriesName(code))
}

// countriesFold makes German names sortable: Ä as A, ß as ss, accents dropped.
var countriesFold = strings.NewReplacer("Ä", "A", "Å", "A", "Ö", "O", "Ü", "U", "ä", "a", "ö", "o", "ü", "u", "ß", "ss",
	"é", "e", "è", "e", "ç", "c", "ô", "o", "ã", "a").Replace

// countriesNames: the German names by ISO code (Unicode CLDR, as Core's internal/country).
var countriesNames = map[string]string{
	"AD": "Andorra",
	"AE": "Vereinigte Arabische Emirate",
	"AF": "Afghanistan",
	"AG": "Antigua und Barbuda",
	"AI": "Anguilla",
	"AL": "Albanien",
	"AM": "Armenien",
	"AO": "Angola",
	"AR": "Argentinien",
	"AS": "Amerikanisch-Samoa",
	"AT": "Österreich",
	"AU": "Australien",
	"AW": "Aruba",
	"AX": "Ålandinseln",
	"AZ": "Aserbaidschan",
	"BA": "Bosnien und Herzegowina",
	"BB": "Barbados",
	"BD": "Bangladesch",
	"BE": "Belgien",
	"BF": "Burkina Faso",
	"BG": "Bulgarien",
	"BH": "Bahrain",
	"BI": "Burundi",
	"BJ": "Benin",
	"BL": "St. Barthélemy",
	"BM": "Bermuda",
	"BN": "Brunei Darussalam",
	"BO": "Bolivien",
	"BR": "Brasilien",
	"BS": "Bahamas",
	"BT": "Bhutan",
	"BW": "Botsuana",
	"BY": "Belarus",
	"BZ": "Belize",
	"CA": "Kanada",
	"CD": "Kongo-Kinshasa",
	"CF": "Zentralafrikanische Republik",
	"CG": "Kongo-Brazzaville",
	"CH": "Schweiz",
	"CI": "Côte d’Ivoire",
	"CK": "Cookinseln",
	"CL": "Chile",
	"CM": "Kamerun",
	"CN": "China",
	"CO": "Kolumbien",
	"CR": "Costa Rica",
	"CU": "Kuba",
	"CV": "Cabo Verde",
	"CW": "Curaçao",
	"CY": "Zypern",
	"CZ": "Tschechien",
	"DE": "Deutschland",
	"DJ": "Dschibuti",
	"DK": "Dänemark",
	"DM": "Dominica",
	"DO": "Dominikanische Republik",
	"DZ": "Algerien",
	"EC": "Ecuador",
	"EE": "Estland",
	"EG": "Ägypten",
	"EH": "Westsahara",
	"ER": "Eritrea",
	"ES": "Spanien",
	"ET": "Äthiopien",
	"FI": "Finnland",
	"FJ": "Fidschi",
	"FK": "Falklandinseln",
	"FM": "Mikronesien",
	"FO": "Färöer",
	"FR": "Frankreich",
	"GA": "Gabun",
	"GB": "Vereinigtes Königreich",
	"GD": "Grenada",
	"GE": "Georgien",
	"GG": "Guernsey",
	"GH": "Ghana",
	"GL": "Grönland",
	"GM": "Gambia",
	"GN": "Guinea",
	"GQ": "Äquatorialguinea",
	"GR": "Griechenland",
	"GS": "Südgeorgien und die Südlichen Sandwichinseln",
	"GT": "Guatemala",
	"GU": "Guam",
	"GW": "Guinea-Bissau",
	"GY": "Guyana",
	"HK": "Sonderverwaltungsregion Hongkong",
	"HM": "Heard und McDonaldinseln",
	"HN": "Honduras",
	"HR": "Kroatien",
	"HT": "Haiti",
	"HU": "Ungarn",
	"ID": "Indonesien",
	"IE": "Irland",
	"IL": "Israel",
	"IM": "Isle of Man",
	"IN": "Indien",
	"IO": "Britisches Territorium im Indischen Ozean",
	"IQ": "Irak",
	"IR": "Iran",
	"IS": "Island",
	"IT": "Italien",
	"JE": "Jersey",
	"JM": "Jamaika",
	"JO": "Jordanien",
	"JP": "Japan",
	"KE": "Kenia",
	"KG": "Kirgisistan",
	"KH": "Kambodscha",
	"KI": "Kiribati",
	"KM": "Komoren",
	"KN": "St. Kitts und Nevis",
	"KP": "Nordkorea",
	"KR": "Südkorea",
	"KW": "Kuwait",
	"KY": "Kaimaninseln",
	"KZ": "Kasachstan",
	"LA": "Laos",
	"LB": "Libanon",
	"LC": "St. Lucia",
	"LI": "Liechtenstein",
	"LK": "Sri Lanka",
	"LR": "Liberia",
	"LS": "Lesotho",
	"LT": "Litauen",
	"LU": "Luxemburg",
	"LV": "Lettland",
	"LY": "Libyen",
	"MA": "Marokko",
	"MC": "Monaco",
	"MD": "Republik Moldau",
	"ME": "Montenegro",
	"MF": "St. Martin",
	"MG": "Madagaskar",
	"MH": "Marshallinseln",
	"MK": "Nordmazedonien",
	"ML": "Mali",
	"MM": "Myanmar",
	"MN": "Mongolei",
	"MO": "Sonderverwaltungsregion Macau",
	"MP": "Nördliche Marianen",
	"MR": "Mauretanien",
	"MS": "Montserrat",
	"MT": "Malta",
	"MU": "Mauritius",
	"MV": "Malediven",
	"MW": "Malawi",
	"MX": "Mexiko",
	"MY": "Malaysia",
	"MZ": "Mosambik",
	"NA": "Namibia",
	"NC": "Neukaledonien",
	"NE": "Niger",
	"NF": "Norfolkinsel",
	"NG": "Nigeria",
	"NI": "Nicaragua",
	"NL": "Niederlande",
	"NO": "Norwegen",
	"NP": "Nepal",
	"NU": "Niue",
	"NZ": "Neuseeland",
	"OM": "Oman",
	"PA": "Panama",
	"PE": "Peru",
	"PF": "Französisch-Polynesien",
	"PG": "Papua-Neuguinea",
	"PH": "Philippinen",
	"PK": "Pakistan",
	"PL": "Polen",
	"PM": "St. Pierre und Miquelon",
	"PN": "Pitcairninseln",
	"PR": "Puerto Rico",
	"PS": "Palästinensische Autonomiegebiete",
	"PT": "Portugal",
	"PW": "Palau",
	"PY": "Paraguay",
	"QA": "Katar",
	"RO": "Rumänien",
	"RS": "Serbien",
	"RU": "Russland",
	"RW": "Ruanda",
	"SA": "Saudi-Arabien",
	"SB": "Salomonen",
	"SC": "Seychellen",
	"SD": "Sudan",
	"SE": "Schweden",
	"SG": "Singapur",
	"SH": "St. Helena",
	"SI": "Slowenien",
	"SK": "Slowakei",
	"SL": "Sierra Leone",
	"SM": "San Marino",
	"SN": "Senegal",
	"SO": "Somalia",
	"SR": "Suriname",
	"SS": "Südsudan",
	"ST": "São Tomé und Príncipe",
	"SV": "El Salvador",
	"SX": "Sint Maarten",
	"SY": "Syrien",
	"SZ": "Eswatini",
	"TC": "Turks- und Caicosinseln",
	"TD": "Tschad",
	"TF": "Französische Süd- und Antarktisgebiete",
	"TG": "Togo",
	"TH": "Thailand",
	"TJ": "Tadschikistan",
	"TL": "Timor-Leste",
	"TM": "Turkmenistan",
	"TN": "Tunesien",
	"TO": "Tonga",
	"TR": "Türkei",
	"TT": "Trinidad und Tobago",
	"TW": "Taiwan",
	"TZ": "Tansania",
	"UA": "Ukraine",
	"UG": "Uganda",
	"US": "Vereinigte Staaten",
	"UY": "Uruguay",
	"UZ": "Usbekistan",
	"VC": "St. Vincent und die Grenadinen",
	"VE": "Venezuela",
	"VG": "Britische Jungferninseln",
	"VI": "Amerikanische Jungferninseln",
	"VN": "Vietnam",
	"VU": "Vanuatu",
	"WF": "Wallis und Futuna",
	"WS": "Samoa",
	"XK": "Kosovo",
	"YE": "Jemen",
	"ZA": "Südafrika",
	"ZM": "Sambia",
	"ZW": "Simbabwe",
	// not in CLDR's short list above, but known to the database (geo.Valid)
	"AQ": "Antarktis",
	"BQ": "Karibische Niederlande",
	"BV": "Bouvetinsel",
	"CC": "Kokosinseln",
	"CX": "Weihnachtsinsel",
	"GF": "Französisch-Guayana",
	"GI": "Gibraltar",
	"GP": "Guadeloupe",
	"MQ": "Martinique",
	"NR": "Nauru",
	"RE": "Réunion",
	"SJ": "Spitzbergen und Jan Mayen",
	"TK": "Tokelau",
	"TV": "Tuvalu",
	"UM": "Amerikanische Überseeinseln",
	"VA": "Vatikanstadt",
	"YT": "Mayotte",
	"EU": "Europa",
	"AP": "Asien-Pazifik",
}
