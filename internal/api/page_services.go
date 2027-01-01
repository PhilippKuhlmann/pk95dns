package api

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"pk95dns/internal/filter"
	"pk95dns/internal/lists"
)

// The page "Dienste": whole services blocked for the whole network, grouped, one form that
// replaces the selection through PUT /api/services (static/pages/services.js).

type servicesPage struct {
	Error   string
	Groups  []servicesGroup
	Blocked []string // stored selection (data-saved: "nicht gespeichert" compares with it)
	Count   string   // "3 Dienste ausgewählt"
}

type servicesGroup struct {
	Key, Label string
	Services   []servicesItem
	On         int
	Notes      []servicesNote // the maintained lists of its services
}

// servicesNote is the state of a maintained list; Failed: it could not be downloaded.
type servicesNote struct {
	Text   string
	Failed bool
}

type servicesItem struct {
	ID, Name string
	On       bool
}

// servicesGroups is the display order of the groups (filter.serviceGroups) with their names.
var servicesGroups = []struct{ Key, Label string }{
	{"adult", "Jugendschutz"}, {"social", "Soziale Netzwerke"}, {"messenger", "Messenger"}, {"dating", "Dating"}, {"video", "Video und Streaming"}, {"music", "Musik"},
	{"gaming", "Spiele"}, {"shopping", "Shopping"}, {"ai", "KI-Dienste"}, {"work", "Dateien und Fernwartung"}, {"other", "Sonstige"},
}

func init() {
	pageLoaders["services"] = func(a *API, r *http.Request) any {
		p := &servicesPage{}
		var v servicesJSON
		if p.Error = a.apiGet(r, "/api/services", &v); p.Error != "" {
			return p
		}
		p.Blocked = v.Blocked
		if p.Blocked == nil {
			p.Blocked = []string{}
		}
		p.Groups = servicesGrouped(v.Services, p.Blocked)
		for i := range p.Groups {
			for _, s := range p.Groups[i].Services {
				if l, used := v.Lists[s.ID]; used {
					p.Groups[i].Notes = append(p.Groups[i].Notes, servicesListNote(s.Name, l))
				}
			}
			if p.Groups[i].Key == "adult" && len(p.Groups[i].Notes) == 0 {
				p.Groups[i].Notes = []servicesNote{{Text: "Gesperrt wird nach gepflegten Listen. Sie werden beim ersten Einschalten geladen."}}
			}
		}
		p.Count = servicesCount(len(p.Blocked))
		return p
	}
}

// servicesGrouped sorts the services by name into the groups, unknown groups into "other",
// without empty groups.
func servicesGrouped(list []filter.Service, blocked []string) []servicesGroup {
	list = slices.Clone(list)
	slices.SortStableFunc(list, func(a, b filter.Service) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	known := map[string]bool{}
	for _, g := range servicesGroups {
		known[g.Key] = true
	}
	var out []servicesGroup
	for _, g := range servicesGroups {
		group := servicesGroup{Key: g.Key, Label: g.Label}
		for _, s := range list {
			if s.Group == g.Key || g.Key == "other" && !known[s.Group] {
				on := slices.Contains(blocked, s.ID)
				group.Services = append(group.Services, servicesItem{ID: s.ID, Name: s.Name, On: on})
				if on {
					group.On++
				}
			}
		}
		if len(group.Services) > 0 {
			out = append(out, group)
		}
	}
	return out
}

// servicesListNote tells what the maintained list of a service blocks at the moment.
func servicesListNote(name string, l lists.ServiceList) servicesNote {
	switch {
	case l.Rules == 0 && l.LastError != "":
		return servicesNote{name + ": Die Liste ist gerade nicht zu laden (" + l.LastError + "). Gesperrt sind nur die bekanntesten Seiten, PK95 DNS versucht es weiter.", true}
	case l.Rules == 0:
		return servicesNote{name + ": Die Liste wird geladen. Bis dahin sind die bekanntesten Seiten gesperrt.", false}
	}
	return servicesNote{name + ": " + formatInt(l.Rules) + " Adressen, Stand " + time.UnixMilli(l.UpdatedAt).Format("02.01.2006") + ".", false}
}

// servicesCount is the line of the save bar (static/pages/services.js writes the same).
func servicesCount(n int) string {
	switch n {
	case 0:
		return "Kein Dienst ausgewählt"
	case 1:
		return "1 Dienst ausgewählt"
	}
	return strconv.Itoa(n) + " Dienste ausgewählt"
}
