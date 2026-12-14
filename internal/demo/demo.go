// Package demo is the demo mode of PK95 DNS (PK95_DEMO=1, PK95 UI kit README → Demo mode):
// the sample data of PK95 Core's demo (the Muster GmbH network, app/Demo/Apps/DnsDemo.php)
// in a fresh store, the traffic that keeps the query log and the statistics moving, and the
// stand-ins for everything that would reach outside: list downloads, the upstream test,
// upstream health, the country database and reverse DNS.
//
// The app wires it (internal/app); nothing here opens a connection, and the network gate
// (internal/netguard) is closed in demo mode as well.
package demo

import (
	"context"
	"fmt"
	"hash/crc32"
	"net/netip"
	"strings"
	"sync"
	"time"

	"pk95dns/internal/cache"
	"pk95dns/internal/config"
	"pk95dns/internal/dnsserver"
	"pk95dns/internal/store"
	"pk95dns/internal/upstream"
)

// Login of the demo (shown on the login page).
const (
	User     = "demo"
	Password = "pk95-demo-2026"
)

// Enabled reports whether a PK95_DEMO value switches demo mode on: 1, true, yes or on
// (case-insensitive).
func Enabled(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Demo holds the state of one demo run: the start time the sample data are relative to and
// the counters behind the upstream health and the cache numbers of the status.
type Demo struct {
	start  time.Time
	downAt time.Time // drucker-eg stopped asking

	mu        sync.Mutex
	upstreams map[string]int64 // forwarded queries per upstream (7 days + live)
	failures  map[string]int64
	avgMS     map[string]float64
	hits      int64
	misses    int64
	refreshes map[string]int // list URL → refreshes so far (rule counts move a little)
}

// New starts a demo run at now.
func New(now time.Time) *Demo {
	return &Demo{
		start:     now,
		downAt:    now.Add(-printerDown * time.Second),
		upstreams: map[string]int64{},
		failures:  map[string]int64{quad9: 3, cloudflare: 1},
		avgMS:     map[string]float64{quad9: 15.6, cloudflare: 11.9},
		refreshes: map[string]int{},
	}
}

// StartedAt is the start the status reports: the sample server has been up for nine days.
func (d *Demo) StartedAt() time.Time { return d.start.Add(-uptime * time.Second) }

// DNSStatus is the listener status the status reports. The demo has no DNS listener; the
// sample server answers on port 53.
func (d *Demo) DNSStatus() dnsserver.ListenStatus {
	return dnsserver.ListenStatus{Listen: "0.0.0.0:53", UDP: true, TCP: true}
}

// Hostnames are the reverse-DNS names of the sample devices (ip → name).
func (d *Demo) Hostnames() map[string]string {
	out := make(map[string]string, len(devices))
	for _, dv := range devices {
		out[dv.ip] = dv.host
	}
	return out
}

// GeoDate is the date of the "country database": the first of this month.
func (d *Demo) GeoDate() string {
	t := d.start.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC).Format("2006-01-02")
}

// GeoCountries are the countries of the answer addresses of the sample names.
func (d *Demo) GeoCountries() map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for _, n := range allowedNames {
		if n.country == "" {
			continue
		}
		for _, part := range strings.Split(n.v4+", "+n.v6, ",") {
			if a, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
				out[a] = n.country
			}
		}
	}
	return out
}

// CacheStats are the numbers of the answer cache in the status.
func (d *Demo) CacheStats() cache.Stats {
	d.mu.Lock()
	defer d.mu.Unlock()
	return cache.Stats{Entries: 6824, Hits: d.hits, Misses: d.misses}
}

// Health is the health of the main upstreams of s, as the status shows it.
func (d *Demo) Health(s config.Settings) []upstream.Health {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]upstream.Health, 0, len(s.Upstreams))
	now := time.Now().UnixMilli()
	for _, addr := range s.Upstreams {
		avg, ok := d.avgMS[addr]
		if !ok {
			avg = float64(int(rngFor("dns.avg."+addr).float(8, 30)*10)) / 10
		}
		out = append(out, upstream.Health{Address: addr, OK: true, AvgMS: avg, Queries: d.upstreams[addr],
			Failures: d.failures[addr], LastOK: now})
	}
	return out
}

// count adds one answered query to the cache and upstream numbers.
func (d *Demo) count(upstreamAddr string, cached bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case cached:
		d.hits++
	case upstreamAddr != "":
		d.misses++
		d.upstreams[upstreamAddr]++
	}
}

// TestUpstream stands in for the upstream test (POST /api/upstreams/test): an address that
// can not be used fails as in the real test, every other one answers after 7 to 24 ms, as
// in Core's demo. Nothing is sent.
func (d *Demo) TestUpstream(ctx context.Context, addr string, _ []string, _ time.Duration) (time.Duration, error) {
	if _, err := upstream.ParseAddress(addr); err != nil {
		return 0, err
	}
	rtt := time.Duration(rngFor("dns.test."+addr).float(7, 24) * float64(time.Millisecond))
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-time.After(rtt):
	}
	return rtt, nil
}

// listDelay is how long a list "download" takes, so the interface shows the update.
var listDelay = 700 * time.Millisecond

// FetchList stands in for a list download: the rules of the sample data that belong to the
// list, and its rule count. Each update moves the count a little; a list the sample data do
// not know gets a count of its own. Nothing is downloaded.
func (d *Demo) FetchList(ctx context.Context, l store.List) ([]byte, int, error) {
	select {
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	case <-time.After(listDelay):
	}
	d.mu.Lock()
	n := d.refreshes[l.URL]
	d.refreshes[l.URL]++
	d.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, "! %s (PK95 DNS Demo: nur die Regeln der Beispieldaten)\n", l.Name)
	rules, base := 0, 0
	for i, sl := range sampleLists {
		if sl.url != l.URL {
			continue
		}
		base = sl.rules
		for _, line := range sampleListRules(int64(i + 1)) {
			b.WriteString(line + "\n")
			rules++
		}
	}
	if rules == 0 {
		b.WriteString("||ads.example.com^\n||tracker.example.net^\n")
	}
	if base == 0 {
		base = 20000 + int(crc32.ChecksumIEEE([]byte(l.URL))%280000)
	}
	// every update: some rules more or less, as a real list changes from day to day
	delta := int(rngFor(fmt.Sprintf("dns.list.%s.%d", l.URL, n)).float(-40, 160))
	return []byte(b.String()), max(1, base+delta*(n+1)), nil
}

// sampleListRules are the rules of sample list id (1-based) that the sample names hit.
func sampleListRules(id int64) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range blockedNames {
		if n.reason == "list" && n.list == id && !seen[n.rule] {
			seen[n.rule] = true
			out = append(out, n.rule)
		}
	}
	switch id {
	case 1:
		// blocked here, let through by the allow list (6)
		out = append(out, "||googleadservices.com^")
	case 6:
		out = append(out, "@@||www.googleadservices.com^")
	}
	return out
}
