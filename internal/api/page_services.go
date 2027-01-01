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
	Note       string // the state of the maintained list
	Failed     bool   // it could not be downloaded
}

type servicesItem struct {
	ID, Name string
	On       bool
}

// servicesGroups is the display order of the groups (filter.serviceGroups) with their names.
var servicesGroups = []struct{ Key, Label string }{
	{"adult", "Jugendschutz"}, {"social", "Soziale Netzwerke"}, {"messenger", "Messenger"}, {"video", "Video und Streaming"}, {"music", "Musik"},
	{"gaming", "Spiele"}, {"shopping", "Shopping"}, {"ai", "KI-Dienste"}, {"other", "Sonstige"},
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
			if p.Groups[i].Key == "adult" {
				p.Groups[i].Note, p.Groups[i].Failed = servicesListNote(v.Lists["porn"], v.Lists)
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

// servicesListNote tells what the group "Jugendschutz" blocks at the moment.
func servicesListNote(l lists.ServiceList, used map[string]lists.ServiceList) (note string, failed bool) {
	_, on := used["porn"]
	switch {
	case !on:
		return "Gesperrt wird nach einer gepflegten Liste. Sie wird beim ersten Einschalten geladen.", false
	case l.Rules == 0 && l.LastError != "":
		return "Die Liste ist gerade nicht zu laden (" + l.LastError + "). Gesperrt sind nur die bekanntesten Seiten, PK95 DNS versucht es weiter.", true
	case l.Rules == 0:
		return "Die Liste wird geladen. Bis dahin sind die bekanntesten Seiten gesperrt.", false
	}
	return formatInt(l.Rules) + " Adressen gesperrt, Stand " + time.UnixMilli(l.UpdatedAt).Format("02.01.2006") + ".", false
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
