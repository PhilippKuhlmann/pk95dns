package demo

import (
	"context"
	"fmt"
	"hash/crc32"
	"strconv"
	"time"

	"github.com/miekg/dns"

	"pk95dns/internal/config"
	"pk95dns/internal/dnsserver"
	"pk95dns/internal/querylog"
	"pk95dns/internal/stats"
	"pk95dns/internal/store"
)

// The traffic of the sample network: who asks what comes from the model (newDraft), what
// happens to it from the app itself. Every query goes through the filter of the running DNS
// server (Check: lists, custom rules, services, records, SafeSearch, client settings, the
// protection switch), so changes a visitor makes show in the query log and the statistics
// right away. What the filter lets through is answered by the sample upstreams.

// Env connects the traffic to the running app.
type Env struct {
	// Check is the filter decision of the DNS server (dnsserver.Server.Check).
	Check func(name string, qtype uint16, client string) dnsserver.CheckResult
	// ClientName is the configured client name of an IP, DisplayName that or the host name.
	ClientName  func(ip string) string
	DisplayName func(ip string) string
	Settings    func() config.Settings
}

// Sink receives the queries: Log for the query log, Record and ListBlocked for the
// statistics (nil: not counted).
type Sink struct {
	Log         func(store.Query)
	Record      func(stats.Event)
	ListBlocked func(ts time.Time, code string)
}

// logHours is how much query log the demo starts with.
const logHours = 6

// Backfill writes the query log of the last hours (oldest first) and counts the queries of
// the current hour so far into the statistics; the finished hours are in the store already
// (Seed).
func (d *Demo) Backfill(env Env, st *store.Store, rec *stats.Recorder) error {
	now := d.start
	cur := hourStart(now)
	var batch []store.Query
	flush := func() error {
		err := st.InsertQueries(batch)
		batch = batch[:0]
		return err
	}
	for h := cur - logHours*3600; h <= cur; h += 3600 {
		from, to := time.Unix(h, 0), time.Unix(h+3600, 0)
		if to.After(now) {
			to = now
		}
		part := to.Sub(from).Hours()
		n := int(round(hourAt(h).queries * part))
		r := rngFor("dns.log." + strconv.FormatInt(h, 10))
		sink := Sink{Log: func(q store.Query) { batch = append(batch, q) }}
		if h == cur {
			sink.Record, sink.ListBlocked = rec.Record, rec.RecordListBlocked
		}
		s := env.Settings()
		for _, ts := range spread(r, n, from, to) {
			d.emit(env, s, newDraft(r, ts, d.downAt), sink)
			if len(batch) >= 5000 {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
	return flush()
}

// tick is how often the live traffic is generated.
const tick = 500 * time.Millisecond

// Run keeps the sample network asking until ctx is done: as many queries per second as the
// curve has for the current hour.
func (d *Demo) Run(ctx context.Context, env Env, sink Sink) {
	t := time.NewTicker(tick)
	defer t.Stop()
	last := time.Now()
	if last.Before(d.start) {
		last = d.start
	}
	var due float64
	var seq uint64
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if !now.After(last) {
				continue
			}
			due += hourAt(hourStart(now)).queries / 3600 * now.Sub(last).Seconds()
			n := int(due)
			due -= float64(n)
			seq++
			r := rngFor(fmt.Sprintf("dns.live.%d.%d", d.start.UnixNano(), seq))
			s := env.Settings()
			for _, ts := range spread(r, n, last, now) {
				d.emit(env, s, newDraft(r, ts, d.downAt), sink)
			}
			last = now
		}
	}
}

// emit decides one query and hands it to the sink.
func (d *Demo) emit(env Env, s config.Settings, dr draft, sink Sink) {
	q, ev, listBlocked, counted := d.decide(env, s, dr)
	if sink.Log != nil {
		sink.Log(q)
	}
	if sink.Record != nil {
		sink.Record(ev)
		if listBlocked != nil && sink.ListBlocked != nil {
			sink.ListBlocked(dr.ts, *listBlocked)
		}
		if counted {
			d.count(q.Upstream, q.Cached)
		}
	}
}

// decide builds the query log entry and the statistics event of a draft. listBlocked is
// the country of a name blocked by a list, rule or service ("" unknown, nil otherwise);
// counted: the query reached the cache or an upstream.
func (d *Demo) decide(env Env, s config.Settings, dr draft) (q store.Query, ev stats.Event, listBlocked *string, counted bool) {
	ip, name := dr.ip, env.DisplayName(dr.ip)
	if s.AnonymizeIP {
		// as the DNS server: no host names, only configured clients, the address shortened
		name = env.ClientName(dr.ip)
		ip = querylog.Anonymize(ip)
	}
	q = store.Query{TS: dr.ts.UnixMilli(), ClientIP: ip, ClientName: name, Name: dr.name, QType: dr.qtype,
		Status: "ok", Rcode: "NOERROR", ElapsedMS: dr.tiny}
	ev = stats.Event{TS: dr.ts, Client: ip, Name: dr.name}
	defer func() {
		ev.Status, ev.Upstream, ev.ElapsedMS, ev.Cached = q.Status, q.Upstream, q.ElapsedMS, q.Cached
	}()

	if dr.refuse {
		q.Status, q.Reason, q.Rcode = "refused", "any", "NOTIMP"
		return
	}
	res := env.Check(dr.name, dns.StringToType[dr.qtype], dr.ip)
	switch res.Status {
	case "blocked", "blocked_service":
		q.Status, q.Reason, q.Rule, q.ListID, q.Service, q.Answer = res.Status, res.Reason, res.Rule, res.ListID, res.Service, res.Answer
		if q.Answer == "" {
			q.Answer = blockedAnswer(dr.qtype)
		}
		// as the DNS server: the country of a blocked name only when resolving them is on
		code := ""
		switch {
		case !s.Geo.ResolveBlocked || (dr.qtype != "A" && dr.qtype != "AAAA" && dr.qtype != "HTTPS"):
		case dr.block != nil && dr.listed:
			code = dr.block.country
		case dr.allow != nil:
			code = dr.allow.country
		case dr.geo != "":
			code = dr.geo
		}
		q.Country = code
		return q, ev, &code, false
	case "rewrite":
		q.Status, q.Reason, q.Answer = res.Status, res.Reason, res.Answer
		return
	case "safesearch":
		q.Status, q.Reason, q.Answer = res.Status, res.Reason, res.Answer
		switch dr.name {
		case "www.google.com":
			q.Answer = "CNAME forcesafesearch.google.com, 216.239.38.120"
		case "www.youtube.com":
			q.Answer = "CNAME restrictmoderate.youtube.com, 216.239.38.119"
		}
		return
	case "allowed":
		q.Status, q.Reason, q.Rule, q.ListID = res.Status, res.Reason, res.Rule, res.ListID
	}

	// the country filter: the name points to a blocked country only
	if dr.geo != "" && geoBlocks(s, dr) {
		q.Status, q.Reason, q.Answer, q.Country = "blocked_country", "country", blockedAnswer(dr.qtype), dr.geo
		ev.Countries = []string{dr.geo}
		return
	}

	// answered by an upstream or the cache
	switch {
	case dr.allow != nil:
		a := dr.allow
		q.Answer, q.Country = a.v4, a.country
		switch dr.qtype {
		case "AAAA":
			q.Answer = a.v6
		case "HTTPS":
			q.Answer, q.Country = `HTTPS 1 . alpn="h3,h2"`, ""
		}
		if a.via == "ad" {
			q.Upstream, q.ElapsedMS = adUpstream, float64(int(dr.ms/14*100))/100
			return q, ev, nil, true
		}
	case dr.block != nil:
		q.Answer, q.Country = exampleAnswer(dr.name, dr.qtype), dr.block.country
	default:
		q.Answer, q.Country = exampleAnswer(dr.name, dr.qtype), dr.geo
	}
	if q.Country != "" {
		ev.Countries = []string{q.Country}
	}
	if dr.cached && dr.allow != nil {
		q.Cached = true
		return q, ev, nil, true
	}
	q.Upstream, q.ElapsedMS = pickUpstream(s, dr), dr.ms
	if q.ElapsedMS == 0 {
		q.ElapsedMS = 18.4
	}
	return q, ev, nil, true
}

// geoBlocks: the country filter of s blocks the draft's country (protection on, client
// filtered).
func geoBlocks(s config.Settings, dr draft) bool {
	if !s.ProtectionActive(dr.ts) || unfiltered[dr.ip] {
		return false
	}
	listed := contains(s.Geo.Countries, dr.geo)
	switch s.Geo.Mode {
	case config.GeoBlock:
		return listed
	case config.GeoAllow:
		return !listed
	}
	return false
}

func blockedAnswer(qtype string) string {
	if qtype == "AAAA" {
		return "::"
	}
	return "0.0.0.0"
}

// exampleAnswer is the answer of a name the sample data have no address for (a blocked
// name a visitor let through): an address from the documentation ranges.
func exampleAnswer(name, qtype string) string {
	n := crc32.ChecksumIEEE([]byte(name))%250 + 2
	if qtype == "AAAA" {
		return fmt.Sprintf("2001:db8::%x", n)
	}
	return fmt.Sprintf("203.0.113.%d", n)
}

// pickUpstream: Quad9 or Cloudflare as in the sample data, any upstream of the settings
// when a visitor changed them.
func pickUpstream(s config.Settings, dr draft) string {
	if len(s.Upstreams) == 2 && s.Upstreams[0] == quad9 && s.Upstreams[1] == cloudflare {
		if dr.quad9 {
			return quad9
		}
		return cloudflare
	}
	if len(s.Upstreams) == 0 {
		return ""
	}
	return s.Upstreams[int(crc32.ChecksumIEEE([]byte(dr.name+dr.ts.String())))%len(s.Upstreams)]
}
