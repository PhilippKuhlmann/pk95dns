package demo

import (
	"hash/crc32"
	"math"
	"math/rand/v2"
	"sort"
	"strconv"
	"time"

	"pk95dns/internal/stats"
	"pk95dns/internal/store"
)

// The traffic model of DnsDemo.php: queries per hour from a curve (office hours on weekdays,
// quiet nights and weekends), the shares of names, clients, upstreams and countries, and the
// content of single queries. Every number comes from a generator seeded with a fixed key, so
// the same hour has the same numbers on every start.

// rnd is a deterministic random source for a key.
type rnd struct{ *rand.Rand }

func rngFor(key string) rnd {
	return rnd{rand.New(rand.NewPCG(uint64(crc32.ChecksumIEEE([]byte(key))), 0x9e3779b97f4a7c15))}
}

// float returns a number in [lo, hi).
func (r rnd) float(lo, hi float64) float64 { return lo + r.Float64()*(hi-lo) }

// pick returns an index chosen with its weight.
func (r rnd) pick(weights []float64) int {
	var sum float64
	for _, w := range weights {
		sum += w
	}
	x := r.float(0, sum)
	for i, w := range weights {
		x -= w
		if x < 0 {
			return i
		}
	}
	return len(weights) - 1
}

// location of the Muster GmbH: office hours are German hours, whatever TZ the demo runs in.
var location = func() *time.Location {
	if loc, err := time.LoadLocation("Europe/Berlin"); err == nil {
		return loc
	}
	return time.Local
}()

func isoWeekday(t time.Time) int {
	if d := int(t.Weekday()); d != 0 {
		return d
	}
	return 7
}

// office: weekday 7 to 18 o'clock in the company's time.
func office(t time.Time) bool {
	l := t.In(location)
	return isoWeekday(l) <= 5 && l.Hour() >= 7 && l.Hour() < 18
}

// hourBase is one UTC hour of the curve: queries of the whole hour, blocked and cached share.
type hourBase struct {
	queries, blockedRate, cachedRate float64
	work                             bool // office work dominates
}

func hourAt(start int64) hourBase {
	l := time.Unix(start, 0).In(location)
	h := l.Hour()
	r := rngFor("dns.hour." + strconv.FormatInt(start, 10))
	w := work[h] * weekday[isoWeekday(l)]
	queries := (night[h] + w) * r.float(0.9, 1.12)
	// at night phones and IoT talk home: more of it is tracking
	rate := 0.172
	if w > 500 {
		rate = 0.148
	}
	rate += r.float(-0.012, 0.012)
	return hourBase{queries: queries, blockedRate: rate, cachedRate: r.float(0.55, 0.64), work: w > 500}
}

func round(v float64) int64 { return int64(math.Round(v)) }

// deviceWeight is the share of a device at time t: PCs sleep outside office hours, phones
// ask less, drucker-eg is silent since it went down.
func deviceWeight(d device, t time.Time, downAt time.Time) float64 {
	if d.ip == printerEG && !t.Before(downAt) {
		return 0
	}
	in := office(t)
	switch d.kind {
	case kindPC:
		if !in {
			return d.weight * 0.03
		}
	case kindPhone:
		if !in {
			return d.weight * 0.4
		}
	}
	return d.weight
}

// hourSeed builds the statistics of the finished UTC hour start (DnsDemo's formulas, applied
// per hour). countryClients adds the clients per country (only some hours carry them, to
// keep the store small; the counts are distinct clients anyway).
func hourSeed(start int64, downAt time.Time, countryClients bool) stats.Seed {
	hb := hourAt(start)
	q := round(hb.queries)
	b := round(float64(q) * hb.blockedRate)
	c := round(float64(q-b) * hb.cachedRate)
	local := round(float64(q) * 0.071)
	safesearch := round(float64(q) * 0.0016)
	key := strconv.FormatInt(start, 10)
	r := rngFor("dns.ms." + key)
	avg := r.float(6.1, 7.4)

	s := stats.Seed{
		Totals: store.HourStats{Hour: start, Queries: q, Blocked: b, Cached: c, SafeSearch: safesearch,
			Services: round(float64(b) * 0.064), Local: local, ElapsedMS: float64(q) * avg},
		Domains: map[string]int64{}, Allowed: map[string]int64{}, Blocked: map[string]int64{},
		Clients: map[string]int64{}, ClientsBlocked: map[string]int64{}, Upstreams: map[string]stats.UpstreamSeed{},
		Countries: map[string]int64{}, CountriesBlocked: map[string]int64{}, CountriesRemoved: map[string]int64{},
		CountriesListBlocked: map[string]int64{}, CountryClients: map[string][]string{},
	}

	// names
	var wa, wb float64
	for _, n := range allowedNames {
		wa += n.weight
	}
	for _, n := range blockedNames {
		wb += n.weight
	}
	for _, n := range allowedNames {
		v := round(float64(q-b) * 0.62 * n.weight / wa * jitter("dns.top."+n.name))
		s.Allowed[n.name] += v
		s.Domains[n.name] += v
	}
	for _, n := range blockedNames {
		v := round(float64(b) * 0.8 * n.weight / wb * jitter("dns.top."+n.name))
		s.Blocked[n.name] += v
		s.Domains[n.name] += v
	}

	// clients: the share of the hour, blocked scaled to add up to the total
	mid := time.Unix(start+1800, 0)
	weights := make([]float64, len(devices))
	var wsum, bsum float64
	for i, d := range devices {
		weights[i] = deviceWeight(d, mid, downAt) * jitter("dns.client."+d.ip)
		wsum += weights[i]
		if !unfiltered[d.ip] {
			bsum += weights[i] * d.blocked
		}
	}
	for i, d := range devices {
		if weights[i] == 0 {
			continue
		}
		count := float64(q) * weights[i] / wsum
		s.Clients[d.ip] = round(count)
		if !unfiltered[d.ip] && bsum > 0 {
			s.ClientsBlocked[d.ip] = round(math.Min(count, float64(b)*weights[i]*d.blocked/bsum))
		}
	}

	// upstreams
	forwarded := max(0, q-b-c-local-safesearch)
	for _, u := range upstreamShares {
		n := round(float64(forwarded) * u.share)
		ms := r.float(u.min, u.max)
		s.Upstreams[u.addr] = stats.UpstreamSeed{Count: n, SumMS: float64(n) * ms}
	}

	// countries
	public := float64(max(0, q-b-local-safesearch)) * 0.93
	unknownBlocked := round(float64(b) * 0.055)
	s.Totals.UnknownBlocked = unknownBlocked
	s.Totals.CountryUnknown = round(public * 0.011)
	for _, cn := range countries {
		cr := rngFor("dns.country." + cn.code + "." + key)
		count := round(public * cn.share / 100 * cr.float(0.92, 1.08))
		s.Countries[cn.code] = count
		s.CountriesListBlocked[cn.code] = round(float64(b-unknownBlocked) * 0.93 * cn.blockedShare / 100 * cr.float(0.92, 1.08))
		if contains(geoBlocked, cn.code) {
			blocked := round(float64(count) * 0.91)
			s.CountriesBlocked[cn.code] = blocked
			s.Totals.CountryBlocked += blocked
		}
		if cn.code == "CN" {
			s.CountriesRemoved[cn.code] = round(float64(count) * 0.03)
		}
		if countryClients {
			for _, d := range devices[:min(cn.clients, len(devices))] {
				s.CountryClients[cn.code] = append(s.CountryClients[cn.code], d.ip)
			}
		}
	}
	return s
}

// jitter is a fixed factor 0.9–1.1 per key.
func jitter(key string) float64 { return rngFor(key).float(0.9, 1.1) }

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// mergeSeed adds the top lists of src to dst (the totals stay in their own hours).
func mergeSeed(dst *stats.Seed, src stats.Seed) {
	add := func(d, s map[string]int64) {
		for k, v := range s {
			d[k] += v
		}
	}
	add(dst.Domains, src.Domains)
	add(dst.Allowed, src.Allowed)
	add(dst.Blocked, src.Blocked)
	add(dst.Clients, src.Clients)
	add(dst.ClientsBlocked, src.ClientsBlocked)
	add(dst.Countries, src.Countries)
	add(dst.CountriesBlocked, src.CountriesBlocked)
	add(dst.CountriesRemoved, src.CountriesRemoved)
	add(dst.CountriesListBlocked, src.CountriesListBlocked)
	for k, v := range src.Upstreams {
		u := dst.Upstreams[k]
		u.Count += v.Count
		u.SumMS += v.SumMS
		dst.Upstreams[k] = u
	}
	for code, ips := range src.CountryClients {
		for _, ip := range ips {
			if !contains(dst.CountryClients[code], ip) {
				dst.CountryClients[code] = append(dst.CountryClients[code], ip)
			}
		}
	}
}

// --- single queries -----------------------------------------------------------------------

// draft is a query as the model sees it, before the filter decides (traffic.go).
type draft struct {
	ts     time.Time
	ip     string
	kind   byte
	name   string
	qtype  string
	refuse bool   // ANY query, refused
	geo    string // the name points to this blocked country only
	block  *blockedName
	allow  *answered
	cached bool
	ms     float64
	quad9  bool // forwarded to Quad9 rather than Cloudflare (sample upstreams)
	tiny   float64
	listed bool // the blocked name's country is known (70 %)
}

// newDraft is DnsDemo's entry(): who asks what at ts.
func newDraft(r rnd, ts time.Time, downAt time.Time) draft {
	weights := make([]float64, len(devices))
	for i, d := range devices {
		weights[i] = deviceWeight(d, ts, downAt)
	}
	d := devices[r.pick(weights)]
	dr := draft{ts: ts, ip: d.ip, kind: d.kind, qtype: "A", tiny: math.Round(r.float(0.04, 0.25)*100) / 100}
	special := r.Float64()
	roll := r.Float64()
	filtering := !unfiltered[d.ip]

	if special < 0.0025 && d.kind != kindServer {
		dr.name, dr.qtype, dr.refuse = "muster.example", "ANY", true
		return dr
	}
	if special < 0.0065 && filtering && (d.kind == kindPC || d.kind == kindPhone) {
		c := countryBlockedNames[r.IntN(len(countryBlockedNames))]
		dr.name, dr.geo = c.name, c.country
		return dr
	}
	if roll < d.blocked && filtering {
		var pool []*blockedName
		var w []float64
		for i := range blockedNames {
			if containsKind(blockedNames[i].kinds, d.kind) {
				pool = append(pool, &blockedNames[i])
				w = append(w, blockedNames[i].weight)
			}
		}
		if len(pool) == 0 {
			for i := range blockedNames {
				pool = append(pool, &blockedNames[i])
				w = append(w, blockedNames[i].weight)
			}
		}
		b := pool[r.pick(w)]
		dr.block, dr.name = b, b.name
		if d.kind == kindPhone && r.Float64() < 0.3 {
			dr.qtype = "AAAA"
		}
		dr.listed = r.Float64() < 0.7
		return dr
	}

	var pool []*answered
	var w []float64
	for i := range allowedNames {
		if containsKind(allowedNames[i].kinds, d.kind) {
			pool = append(pool, &allowedNames[i])
			w = append(w, allowedNames[i].weight)
		}
	}
	a := pool[r.pick(w)]
	dr.allow, dr.name = a, a.name
	qtypeRoll := r.Float64()
	dr.cached = r.Float64() < 0.58
	dr.quad9 = r.Float64() < 0.58
	dr.ms = math.Round(r.float(6.5, 46)*10) / 10
	switch {
	case a.via == "ad" && a.name[0] == '_':
		dr.qtype = "SRV"
	case a.via == "ad" || a.via == "record" || a.via == "zone":
	case a.v6 != "" && qtypeRoll < 0.3:
		dr.qtype = "AAAA"
	case d.kind == kindPhone && qtypeRoll < 0.42:
		dr.qtype = "HTTPS"
	}
	return dr
}

func containsKind(kinds string, k byte) bool {
	for i := 0; i < len(kinds); i++ {
		if kinds[i] == k {
			return true
		}
	}
	return false
}

// spread returns n times in [from, to), sorted, drawn from r.
func spread(r rnd, n int, from, to time.Time) []time.Time {
	out := make([]time.Time, n)
	span := to.Sub(from)
	for i := range out {
		out[i] = from.Add(time.Duration(r.Float64() * float64(span)))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
}
