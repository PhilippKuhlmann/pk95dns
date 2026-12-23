package api

import (
	"net/http"

	"pk95dns/internal/lists"
)

// The page "Blocklisten": the block and allow lists, adding (with the catalog of known
// lists), editing, switching, updating and removing them (static/pages/lists.js).

type listsPage struct {
	Error    string
	Kinds    []listKind
	Catalog  []lists.CatalogEntry // known lists not added yet
	Updating bool                 // a list downloads: the page refreshes itself
}

type listKind struct {
	Key, Title, Intro, Empty string
	Items                    []listJSON
}

func init() {
	pageLoaders["lists"] = func(a *API, r *http.Request) any {
		p := &listsPage{Kinds: []listKind{
			{Key: "block", Title: "Blocklisten", Intro: "Domains aus diesen Listen werden blockiert. Die Listen werden regelmäßig neu geladen (Einstellungen → Listen).",
				Empty: "Noch keine Blockliste. Füge eine bekannte Liste hinzu, etwa den AdGuard DNS filter."},
			{Key: "allow", Title: "Erlaubnislisten", Intro: "Domains aus diesen Listen werden nie blockiert, auch wenn eine Blockliste sie enthält.",
				Empty: "Noch keine Erlaubnisliste. Sie lohnt sich, wenn eine Blockliste zu viel sperrt."},
		}}
		var all []listJSON
		if p.Error = a.apiGet(r, "/api/lists", &all); p.Error != "" {
			return p
		}
		known := map[string]bool{}
		for _, l := range all {
			known[l.URL] = true
			p.Updating = p.Updating || l.Updating
			for i := range p.Kinds {
				if p.Kinds[i].Key == l.Kind {
					p.Kinds[i].Items = append(p.Kinds[i].Items, l)
				}
			}
		}
		var catalog []lists.CatalogEntry
		if a.apiGet(r, "/api/lists/catalog", &catalog) == "" {
			for _, c := range catalog {
				if !known[c.URL] {
					p.Catalog = append(p.Catalog, c)
				}
			}
		}
		return p
	}
}
