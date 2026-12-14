package demo

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/crypto/bcrypt"

	"pk95dns/internal/config"
	"pk95dns/internal/records"
	"pk95dns/internal/stats"
	"pk95dns/internal/store"
)

// statsDays is how far the sample statistics go back (the default retention).
const statsDays = 30

// hourlyTops: the top lists of the last 8 days are stored per hour (the 24-hour and 7-day
// views read them hour by hour); older days keep their top lists in the first hour of the
// day, which is all the 30-day view needs.
const hourlyTops = 8 * 24

// sampleSettings are the settings of the sample server.
func sampleSettings() config.Settings {
	s := config.Defaults()
	s.Upstreams = []string{quad9, cloudflare}
	s.Fallback = []string{"https://9.9.9.9/dns-query", "https://1.1.1.1/dns-query"}
	s.Bootstrap = []string{"9.9.9.9", "1.1.1.1"}
	s.EncryptedOnly = true
	s.UpstreamMode = config.ModeLoadBalance
	s.UpstreamTimeoutMS = 4000
	s.Conditional = []config.Conditional{
		{Domain: "ad.muster.example", Upstream: adUpstream},
		{Domain: "fritz.box", Upstream: routerIP},
	}
	s.PrivatePTR = true
	s.PrivateUpstreams = []string{routerIP}
	s.CacheEnabled, s.CacheSize, s.CacheMinTTL, s.CacheMaxTTL = true, 20000, 60, 86400
	s.BlockingMode, s.BlockingIPv4, s.BlockingIPv6, s.BlockedTTL = config.BlockNullIP, "", "", 10
	s.Ratelimit, s.RefuseAny, s.DNSSEC, s.DisableIPv6 = 100, true, true, false
	s.AllowedClients = []string{"192.168.10.0/24", "2001:db8:4711::/48", "127.0.0.0/8", "::1/128", "fe80::/10"}
	s.DisallowedClients = []string{}
	s.QuerylogEnabled, s.QuerylogHours, s.AnonymizeIP = true, 168, false
	s.StatsDays = statsDays
	s.ListsUpdateHours = 24
	s.SafeSearch = config.SafeSearch{Google: true, Bing: true, DuckDuckGo: true, YouTube: true, Yandex: true, Pixabay: true}
	s.BlockedServices = append([]string{}, blockedServices...)
	s.ProtectionEnabled = true
	s.Geo = config.Geo{Mode: config.GeoBlock, Countries: append([]string{}, geoBlocked...), ResolveBlocked: true}
	return s.Normalized()
}

// Seed fills a fresh store with the sample data: the login, settings, lists (with their
// local copies in dataDir/lists), custom rules, the zone and records, clients and the
// statistics of the past 30 days. The query log and the current hour come from Backfill.
func (d *Demo) Seed(st *store.Store, rec *stats.Recorder, dataDir string) error {
	steps := []struct {
		what string
		fn   func() error
	}{
		{"Anmeldung", func() error { return seedUser(st) }},
		{"Einstellungen", func() error { return st.SaveSettings(sampleSettings()) }},
		{"Listen", func() error { return d.seedLists(st, dataDir) }},
		{"Eigene Regeln", func() error { return st.SaveCustomRules(customRules) }},
		{"DNS-Einträge", func() error { return d.seedRecords(st) }},
		{"Clients", func() error { return d.seedClients(st) }},
		{"Statistik", func() error { return d.seedStats(st, rec) }},
	}
	for _, s := range steps {
		if err := s.fn(); err != nil {
			return fmt.Errorf("Demo-Daten (%s): %w", s.what, err)
		}
	}
	return nil
}

func seedUser(st *store.Store) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(Password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = st.CreateUser(User, string(hash))
	return err
}

func (d *Demo) ago(seconds int64) int64 { return d.start.UnixMilli() - seconds*1000 }

func (d *Demo) seedLists(st *store.Store, dataDir string) error {
	dir := filepath.Join(dataDir, "lists")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	for i, sl := range sampleLists {
		l := store.List{Name: sl.name, URL: sl.url, Kind: sl.kind, Enabled: sl.enabled, RuleCount: sl.rules}
		if sl.minutes > 0 {
			l.UpdatedAt = d.ago(int64(sl.minutes) * 60)
		}
		created, err := st.CreateList(l)
		if err != nil {
			return err
		}
		if want := int64(i + 1); created.ID != want {
			return fmt.Errorf("Liste %q hat die ID %d statt %d", sl.name, created.ID, want)
		}
		if !sl.enabled {
			continue
		}
		text := "! " + sl.name + " (PK95 DNS Demo: nur die Regeln der Beispieldaten)\n"
		for _, r := range sampleListRules(created.ID) {
			text += r + "\n"
		}
		if err := os.WriteFile(filepath.Join(dir, strconv.FormatInt(created.ID, 10)+".txt"), []byte(text), 0o640); err != nil {
			return err
		}
	}
	return nil
}

func (d *Demo) seedRecords(st *store.Store) error {
	z := records.Zone{Name: zoneName, TTL: 300, PrimaryNS: "ns." + zoneName, Enabled: true}
	if f := records.ValidateZone(&z, nil); len(f) > 0 {
		return fmt.Errorf("Zone: %v", f)
	}
	z, err := st.CreateZone(z)
	if err != nil {
		return err
	}
	zones := []records.Zone{z}
	var others []records.Record
	for _, sr := range sampleRecords {
		r := records.Record{Name: sr.name, Type: sr.typ, Value: sr.value, TTL: sr.ttl, Priority: sr.prio,
			Weight: sr.weight, Port: sr.port, PTR: sr.ptr, Enabled: sr.enabled, ManagedBy: sr.managedBy}
		if f := records.ValidateRecord(&r, zones, others); len(f) > 0 {
			return fmt.Errorf("%s %s: %v", sr.name, sr.typ, f)
		}
		created, err := st.CreateRecord(r)
		if err != nil {
			return err
		}
		if _, err := st.DB.Exec(`UPDATE records SET id = ?, created_at = ? WHERE id = ?`,
			sr.id, d.ago(int64(sr.days)*86400), created.ID); err != nil {
			return err
		}
		created.ID = sr.id
		others = append(others, created)
	}
	// the serial of the last change two days ago, the zone itself 58 days old
	serial, _ := strconv.ParseUint(d.start.UTC().AddDate(0, 0, -2).Format("20060102")+"03", 10, 32)
	_, err = st.DB.Exec(`UPDATE zones SET serial = ?, created_at = ? WHERE id = ?`, serial, d.ago(zoneDays*86400), z.ID)
	return err
}

func (d *Demo) seedClients(st *store.Store) error {
	for _, sc := range sampleClients {
		c := store.Client{Name: sc.name, IDs: sc.ids, UseGlobalSettings: sc.filter == nil, FilteringEnabled: true,
			SafeSearch:        config.SafeSearch{Enabled: sc.safesearch, Google: true, Bing: true, DuckDuckGo: true, YouTube: true, Yandex: true, Pixabay: true},
			UseGlobalServices: sc.services == nil, BlockedServices: append([]string{}, sc.services...)}
		if sc.filter != nil {
			c.FilteringEnabled = *sc.filter
		}
		created, err := st.CreateClient(c)
		if err != nil {
			return err
		}
		if _, err := st.DB.Exec(`UPDATE clients SET created_at = ? WHERE id = ?`, d.ago(int64(sc.days)*86400), created.ID); err != nil {
			return err
		}
	}
	return nil
}

// seedStats stores the finished hours of the past 30 days and sets the 7-day numbers behind
// the upstream health and the cache.
func (d *Demo) seedStats(st *store.Store, rec *stats.Recorder) error {
	cur := hourStart(d.start)
	first := cur - statsDays*24*3600
	var day *stats.Seed // top lists of the current local day (older hours)
	dayKey := ""
	flushDay := func() error {
		if day == nil {
			return nil
		}
		// the day's top lists ride on its first hour; its totals stay as they were
		err := rec.SaveSeed(*day)
		day = nil
		return err
	}
	var q7, b7, c7 int64
	for h := first; h < cur; h += 3600 {
		recent := h >= cur-hourlyTops*3600
		s := hourSeed(h, d.downAt, recent && (h/3600)%6 == 0)
		if h >= cur-7*24*3600 {
			q7, b7, c7 = q7+s.Totals.Queries, b7+s.Totals.Blocked, c7+s.Totals.Cached
		}
		if recent {
			if err := flushDay(); err != nil {
				return err
			}
			if err := rec.SaveSeed(s); err != nil {
				return err
			}
			continue
		}
		key := time.Unix(h, 0).In(location).Format("2006-01-02")
		if key != dayKey {
			if err := flushDay(); err != nil {
				return err
			}
			dayKey = key
			day = &s // the first hour of the day carries its totals and the day's top lists
			continue
		}
		mergeSeed(day, s)
		if err := rec.SaveSeed(stats.Seed{Totals: s.Totals}); err != nil {
			return err
		}
	}
	if err := flushDay(); err != nil {
		return err
	}

	forwarded := float64(q7-b7-c7) * 1.31
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hits, d.misses = int64(float64(c7)*1.31), int64(forwarded)
	d.upstreams[quad9] = int64(forwarded * 0.58)
	d.upstreams[cloudflare] = int64(forwarded * 0.42)
	return nil
}

func hourStart(t time.Time) int64 {
	s := t.Unix()
	return s - ((s%3600)+3600)%3600
}
