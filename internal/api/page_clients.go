package api

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"pk95dns/internal/store"
)

// The page "Clients" (Core: internal/modules/dnsserver/clients): devices and networks with their
// own filter, SafeSearch and blocked services, and the devices that asked in the last 24 hours.
// Adding, editing and deleting is static/pages/clients.js. The searches of both tables filter in
// the browser and stand in the address (search, seen), so reload and back keep them.

type clientsPage struct {
	Error          string
	Search, Seen   string // the text of the two searches
	Clients        []clientsRow
	Recent         []recentClient
	Groups         []clientsGroup // the services for the dialog, by group
	Engines        []clientsOption
	ServicesFailed bool // /api/services did not answer: the ids stand for the names
}

type clientsRow struct {
	store.Client
	Services string // the blocked services by name
}

type clientsOption struct{ Value, Label string }

type clientsGroup struct {
	Key, Label string
	Services   []clientsOption
}

// clientsEngines are the search engines SafeSearch knows (config.SafeSearch).
var clientsEngines = []clientsOption{{"google", "Google"}, {"bing", "Bing"}, {"duckduckgo", "DuckDuckGo"}, {"youtube", "YouTube"},
	{"yandex", "Yandex"}, {"pixabay", "Pixabay"}}

// clientsGroups are the groups of the services, in this order (filter.serviceGroups).
var clientsGroups = []clientsOption{{"adult", "Jugendschutz"}, {"social", "Soziale Netzwerke"}, {"messenger", "Messenger"}, {"dating", "Dating"}, {"video", "Video und Streaming"}, {"music", "Musik"},
	{"gaming", "Spiele"}, {"shopping", "Shopping"}, {"ai", "KI-Dienste"}, {"work", "Dateien und Fernwartung"}, {"other", "Sonstige"}}

func init() {
	pageLoaders["clients"] = func(a *API, r *http.Request) any {
		q := r.URL.Query()
		p := &clientsPage{Search: strings.TrimSpace(q.Get("search")), Seen: strings.TrimSpace(q.Get("seen")), Engines: clientsEngines}
		var found clientsJSON
		if p.Error = a.apiGet(r, "/api/clients", &found); p.Error != "" {
			return p
		}
		var all servicesJSON
		p.ServicesFailed = a.apiGet(r, "/api/services", &all) != ""
		names := map[string]string{}
		byGroup := map[string][]clientsOption{}
		sort.SliceStable(all.Services, func(i, j int) bool {
			return strings.ToLower(all.Services[i].Name) < strings.ToLower(all.Services[j].Name)
		})
		for _, s := range all.Services {
			names[s.ID] = s.Name
			g := s.Group
			if !clientsKnownGroup(g) {
				g = "other"
			}
			byGroup[g] = append(byGroup[g], clientsOption{Value: s.ID, Label: s.Name})
		}
		for _, g := range clientsGroups {
			if len(byGroup[g.Value]) > 0 {
				p.Groups = append(p.Groups, clientsGroup{Key: g.Value, Label: g.Label, Services: byGroup[g.Value]})
			}
		}
		for _, c := range found.Clients {
			row := clientsRow{Client: c}
			list := make([]string, len(c.BlockedServices))
			for i, id := range c.BlockedServices {
				if list[i] = names[id]; list[i] == "" {
					list[i] = id
				}
			}
			row.Services = strings.Join(list, ", ")
			p.Clients = append(p.Clients, row)
		}
		p.Recent = found.Recent
		return p
	}

	// clientsClock: a time of the last day: only the time when it was today, else "02.01., 15:04"
	pageFuncs["clientsClock"] = func(ms int64) string {
		if ms <= 0 {
			return "–"
		}
		at := time.UnixMilli(ms)
		if at.Format(time.DateOnly) == time.Now().Format(time.DateOnly) {
			return at.Format("15:04")
		}
		return at.Format("02.01., 15:04")
	}
	// clientsShort: the first label of a host name, the name a new client gets
	pageFuncs["clientsShort"] = func(host string) string {
		name, _, _ := strings.Cut(host, ".")
		return name
	}
	pageFuncs["clientsCount"] = func(n int) string {
		if n == 1 {
			return "1 Client"
		}
		return formatInt(n) + " Clients"
	}
	pageFuncs["clientsDevices"] = func(n int) string {
		if n == 1 {
			return "1 Gerät"
		}
		return formatInt(n) + " Geräte"
	}
}

func clientsKnownGroup(g string) bool {
	for _, k := range clientsGroups {
		if k.Value == g {
			return true
		}
	}
	return false
}
