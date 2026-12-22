package stats

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pk95dns/internal/config"
	"pk95dns/internal/store"
)

// base is 2026-11-09 12:30:00 UTC; its hour starts at 12:00.
var base = time.Date(2026, 11, 9, 12, 30, 0, 0, time.UTC)

func baseHour() int64 { return hourOf(base.Unix()) }

type clock struct{ ms atomic.Int64 }

func newClock(t time.Time) *clock {
	c := &clock{}
	c.ms.Store(t.UnixMilli())
	return c
}
func (c *clock) now() time.Time      { return time.UnixMilli(c.ms.Load()).UTC() }
func (c *clock) set(t time.Time)     { c.ms.Store(t.UnixMilli()) }
func (c *clock) add(d time.Duration) { c.ms.Add(d.Milliseconds()) }

func newTest(t *testing.T) (*Recorder, *store.Store, *clock) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	r := New(st)
	if r.loc != time.Local {
		t.Fatal("day boundaries must default to time.Local (TZ)")
	}
	r.loc = time.UTC // the tests below do not depend on the machine's time zone
	c := newClock(base)
	r.now = c.now
	return r, st, c
}

func summary(t *testing.T, r *Recorder, hours int, now time.Time) Summary {
	t.Helper()
	s, err := r.Summary(hours, now)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestHourOf(t *testing.T) {
	tests := []struct{ in, want int64 }{
		{0, 0}, {3599, 0}, {3600, 3600}, {7199, 3600}, {-1, -3600}, {-3600, -3600},
		{base.Unix(), time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC).Unix()},
	}
	for _, tt := range tests {
		if got := hourOf(tt.in); got != tt.want {
			t.Errorf("hourOf(%d) = %d, want %d", tt.in, got, tt.want)
		}
	}
	days := dayStarts(base, time.UTC, 2)
	if got, want := days, []int64{
		time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC).Unix(),
		time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC).Unix(),
		time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC).Unix(),
	}; !slices.Equal(got, want) {
		t.Errorf("dayStarts = %v, want %v", got, want)
	}
}

func TestStatusMapping(t *testing.T) {
	tests := []struct {
		name string
		ev   Event
		want Totals
		// expected top list membership
		domain, blocked, client, clientBlocked, upstream bool
	}{
		{"ok", Event{Status: "ok", Name: "a.example", Client: "10.0.0.1", Upstream: "9.9.9.9", ElapsedMS: 10},
			Totals{Queries: 1, AvgMS: 10}, true, false, true, false, true},
		{"cached", Event{Status: "ok", Name: "a.example", Client: "10.0.0.1", Cached: true},
			Totals{Queries: 1, Cached: 1}, true, false, true, false, false},
		{"blocked", Event{Status: "blocked", Name: "ads.example", Client: "10.0.0.1"},
			Totals{Queries: 1, Blocked: 1, BlockedPct: 100}, true, true, true, true, false},
		{"blocked_service", Event{Status: "blocked_service", Name: "tiktok.com", Client: "10.0.0.1"},
			Totals{Queries: 1, Blocked: 1, BlockedPct: 100, Services: 1}, true, true, true, true, false},
		{"safesearch", Event{Status: "safesearch", Name: "www.google.de", Client: "10.0.0.1", Upstream: "1.1.1.1", ElapsedMS: 4},
			Totals{Queries: 1, SafeSearch: 1, AvgMS: 4}, true, false, true, false, true},
		{"allowed", Event{Status: "allowed", Name: "good.example", Client: "10.0.0.1"},
			Totals{Queries: 1}, true, false, true, false, false},
		{"refused without name", Event{Status: "refused", Client: "10.0.0.1"},
			Totals{Queries: 1}, false, false, true, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _, _ := newTest(t)
			ev := tt.ev
			ev.TS = base
			r.Record(ev)
			s := summary(t, r, 24, base)
			if s.Totals != tt.want {
				t.Fatalf("totals %+v, want %+v", s.Totals, tt.want)
			}
			check := func(kind string, got int, want bool) {
				if (got > 0) != want {
					t.Errorf("%s: %d entries, want present=%v", kind, got, want)
				}
			}
			check("domain", len(s.TopDomains), tt.domain)
			check("blocked", len(s.TopBlocked), tt.blocked)
			check("client", len(s.TopClients), tt.client)
			check("upstream", len(s.TopUpstreams), tt.upstream)
			if tt.client && (s.TopClients[0].Blocked > 0) != tt.clientBlocked {
				t.Errorf("client blocked = %d, want present=%v", s.TopClients[0].Blocked, tt.clientBlocked)
			}
		})
	}
}

func TestSummaryWindows(t *testing.T) {
	r, st, _ := newTest(t)
	cur := baseHour()
	today := dayStarts(base, time.UTC, 1)[0]
	tests := []struct {
		hours, wantHours, points int
		gran                     string
		first                    int64
	}{
		{24, 24, 24, "hour", cur - 23*hourSec},
		{168, 168, 168, "hour", cur - 167*hourSec},
		{720, 720, 30, "day", today - 29*daySec},
		{0, 24, 24, "hour", cur - 23*hourSec},
		{25, 24, 24, "hour", cur - 23*hourSec},
		{-1, 24, 24, "hour", cur - 23*hourSec},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprint(tt.hours), func(t *testing.T) {
			s := summary(t, r, tt.hours, base)
			if s.Hours != tt.wantHours || s.Granularity != tt.gran || len(s.Series) != tt.points {
				t.Fatalf("hours=%d gran=%s points=%d", s.Hours, s.Granularity, len(s.Series))
			}
			if s.Series[0].T != tt.first*1000 {
				t.Fatalf("first point %d, want %d", s.Series[0].T, tt.first*1000)
			}
			step := hourSec
			if tt.gran == "day" {
				step = daySec
			}
			for i := 1; i < len(s.Series); i++ {
				if s.Series[i].T-s.Series[i-1].T != step*1000 {
					t.Fatalf("step at %d: %d", i, s.Series[i].T-s.Series[i-1].T)
				}
			}
			for _, p := range s.Series {
				if p.Queries != 0 || p.Blocked != 0 {
					t.Fatalf("not zero filled: %+v", p)
				}
			}
			// Empty slices, never nil (JSON []).
			if s.TopDomains == nil || s.TopBlocked == nil || s.TopClients == nil || s.TopUpstreams == nil {
				t.Fatal("nil top list")
			}
		})
	}

	// Stored hours: inside and just outside the windows.
	save := func(hour, queries, blocked int64) {
		if err := st.SaveHour(store.HourStats{Hour: hour, Queries: queries, Blocked: blocked, ElapsedMS: float64(queries)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	save(cur, 1, 0)                // current hour
	save(cur-23*hourSec, 2, 1)     // oldest hour of 24
	save(cur-24*hourSec, 4, 0)     // just outside 24, inside 168
	save(cur-167*hourSec, 8, 0)    // oldest of 168
	save(cur-168*hourSec, 16, 0)   // outside 168
	save(today-29*daySec, 32, 0)   // first hour of the 30-day window
	save(today-29*daySec-1, 64, 0) // hour before (not aligned, but < from)
	save(cur+hourSec, 128, 0)      // future: never counted

	tot := map[int]int64{24: 3, 168: 15, 720: 1 + 2 + 4 + 8 + 16 + 32}
	for hours, want := range tot {
		s := summary(t, r, hours, base)
		if s.Totals.Queries != want {
			t.Errorf("%d: queries %d, want %d", hours, s.Totals.Queries, want)
		}
		var sum int64
		for _, p := range s.Series {
			sum += p.Queries
		}
		if sum != want {
			t.Errorf("%d: series sum %d, want %d", hours, sum, want)
		}
	}
	s24 := summary(t, r, 24, base)
	if s24.Series[0].Queries != 2 || s24.Series[0].Blocked != 1 || s24.Series[23].Queries != 1 {
		t.Fatalf("24h series: first %+v last %+v", s24.Series[0], s24.Series[23])
	}
	if s24.Totals.BlockedPct != 33.3 || s24.Totals.AvgMS != 1 {
		t.Fatalf("pct/avg: %+v", s24.Totals)
	}
	s720 := summary(t, r, 720, base)
	if s720.Series[0].Queries != 32 || s720.Series[29].Queries != 1 {
		t.Fatalf("daily series: first %+v last %+v", s720.Series[0], s720.Series[29])
	}
}

func TestNoDoubleCountAfterFlush(t *testing.T) {
	r, st, c := newTest(t)
	cur := baseHour()
	ev := func(ts time.Time, name string) Event {
		return Event{TS: ts, Name: name, Client: "10.0.0.1", Status: "ok", Upstream: "9.9.9.9", ElapsedMS: 2}
	}
	r.Record(ev(base, "a.example"))
	r.Record(ev(base, "a.example"))
	r.Record(ev(base.Add(-time.Hour), "b.example")) // previous hour, still in memory

	check := func(step string, wantQ, wantA, wantB int64) {
		t.Helper()
		s := summary(t, r, 24, c.now())
		if s.Totals.Queries != wantQ {
			t.Fatalf("%s: queries %d, want %d", step, s.Totals.Queries, wantQ)
		}
		got := map[string]int64{}
		for _, d := range s.TopDomains {
			got[d.Name] = d.Count
		}
		if got["a.example"] != wantA || got["b.example"] != wantB {
			t.Fatalf("%s: domains %v", step, got)
		}
		if len(s.TopClients) != 1 || s.TopClients[0].Count != wantQ {
			t.Fatalf("%s: clients %+v", step, s.TopClients)
		}
		if len(s.TopUpstreams) != 1 || s.TopUpstreams[0].Count != wantQ || s.TopUpstreams[0].AvgMS != 2 {
			t.Fatalf("%s: upstreams %+v", step, s.TopUpstreams)
		}
	}
	check("memory only", 3, 2, 1)
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	check("after flush", 3, 2, 1)
	r.mu.Lock()
	n := len(r.buckets)
	r.mu.Unlock()
	if n != 1 {
		t.Fatalf("previous hour must be dropped (30 min after its end), %d buckets", n)
	}
	r.Record(ev(base, "a.example"))
	check("record after flush", 4, 3, 1)
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	check("second flush", 4, 3, 1)

	// Next hour: the old current hour is kept during the grace period, then dropped.
	c.set(time.Unix(cur+hourSec+60, 0))
	r.Record(ev(c.now(), "c.example"))
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	_, kept := r.buckets[cur]
	r.mu.Unlock()
	if !kept {
		t.Fatal("hour dropped within the grace period")
	}
	c.set(time.Unix(cur+hourSec+10*60, 0))
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	_, kept = r.buckets[cur]
	r.mu.Unlock()
	if kept {
		t.Fatal("hour kept after the grace period")
	}
	s := summary(t, r, 24, c.now())
	if s.Totals.Queries != 5 {
		t.Fatalf("after drop: %d", s.Totals.Queries)
	}
	hs, _ := st.LoadHours(0, 1<<40)
	if len(hs) != 3 {
		t.Fatalf("stored hours %+v", hs)
	}
}

func TestLateEventAfterDrop(t *testing.T) {
	r, st, c := newTest(t)
	cur := baseHour()
	r.Record(Event{TS: base, Name: "a", Status: "ok"})
	c.set(time.Unix(cur+2*hourSec, 0))
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	// A late event for the dropped hour must not replace its stored totals.
	r.Record(Event{TS: base, Name: "late", Status: "ok"})
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	hs, _ := st.LoadHours(cur, cur+hourSec)
	if len(hs) != 1 || hs[0].Queries != 1 {
		t.Fatalf("stored hour changed: %+v", hs)
	}
	s := summary(t, r, 24, c.now())
	if s.Totals.Queries != 2 {
		t.Fatalf("late event lost: %d", s.Totals.Queries)
	}
}

// After the clock went backwards (it ran ahead before), new events count into the current
// hour, not into an hour after the dropped future one.
func TestClockJumpBack(t *testing.T) {
	r, _, c := newTest(t)
	ahead := base.Add(60 * 24 * time.Hour)
	c.set(ahead)
	r.Record(Event{TS: ahead, Name: "a", Status: "ok"})
	c.set(ahead.Add(2 * time.Hour))
	if err := r.Flush(); err != nil { // drops the hour of ahead
		t.Fatal(err)
	}
	c.set(base) // corrected
	for range 10 {
		r.Record(Event{TS: c.now(), Name: "b", Status: "ok"})
	}
	if s := summary(t, r, 24, c.now()); s.Totals.Queries != 10 {
		t.Fatalf("queries after the clock jump = %d, want 10", s.Totals.Queries)
	}
}

func TestTopMerging(t *testing.T) {
	r, st, _ := newTest(t)
	cur := baseHour()
	old := cur - 2*hourSec
	if err := st.SaveHour(store.HourStats{Hour: old, Queries: 8, Blocked: 3}, []store.TopEntry{
		{Kind: kindDomain, Key: "a", Count: 5},
		{Kind: kindDomain, Key: "b", Count: 3},
		{Kind: kindBlocked, Key: "b", Count: 3},
		{Kind: kindClient, Key: "10.0.0.2", Count: 8},
		{Kind: kindClientBlocked, Key: "10.0.0.2", Count: 3},
		{Kind: kindUpstream, Key: "9.9.9.9", Count: 5, Sum: 50},
	}); err != nil {
		t.Fatal(err)
	}
	// A stale stored version of the current hour (memory wins for that hour).
	if err := st.SaveHour(store.HourStats{Hour: cur, Queries: 100}, []store.TopEntry{
		{Kind: kindDomain, Key: "stale", Count: 100},
		{Kind: kindClient, Key: "10.0.0.9", Count: 100},
	}); err != nil {
		t.Fatal(err)
	}
	t1 := base.Add(time.Minute)
	for i := 0; i < 4; i++ {
		r.Record(Event{TS: base, Name: "b", Client: "10.0.0.1", Status: "blocked"})
	}
	r.Record(Event{TS: t1, Name: "c", Client: "10.0.0.1", Status: "ok", Upstream: "9.9.9.9", ElapsedMS: 30})
	r.Record(Event{TS: t1, Name: "c", Client: "10.0.0.2", Status: "ok", Upstream: "1.1.1.1", ElapsedMS: 1})

	s := summary(t, r, 24, base)
	if s.Totals.Queries != 14 || s.Totals.Blocked != 7 {
		t.Fatalf("totals %+v", s.Totals)
	}
	wantDomains := []NameCount{{"b", 7}, {"a", 5}, {"c", 2}}
	if !reflect.DeepEqual(s.TopDomains, wantDomains) {
		t.Fatalf("domains %+v", s.TopDomains)
	}
	if !reflect.DeepEqual(s.TopBlocked, []NameCount{{"b", 7}}) {
		t.Fatalf("blocked %+v", s.TopBlocked)
	}
	wantClients := []ClientCount{
		{IP: "10.0.0.2", Count: 9, Blocked: 3, LastSeen: t1.UnixMilli()},
		{IP: "10.0.0.1", Count: 5, Blocked: 4, LastSeen: t1.UnixMilli()},
	}
	if !reflect.DeepEqual(s.TopClients, wantClients) {
		t.Fatalf("clients %+v", s.TopClients)
	}
	wantUp := []UpstreamCount{{"9.9.9.9", 6, 13.33}, {"1.1.1.1", 1, 1}}
	if !reflect.DeepEqual(s.TopUpstreams, wantUp) {
		t.Fatalf("upstreams %+v", s.TopUpstreams)
	}

	// A client only in the store: LastSeen is its latest hour.
	if err := st.SaveHour(store.HourStats{Hour: old - hourSec, Queries: 1}, []store.TopEntry{
		{Kind: kindClient, Key: "10.0.0.3", Count: 1},
	}); err != nil {
		t.Fatal(err)
	}
	s = summary(t, r, 24, base)
	last := s.TopClients[len(s.TopClients)-1]
	if last.IP != "10.0.0.3" || last.LastSeen != (old-hourSec)*1000 {
		t.Fatalf("stored client %+v", last)
	}
}

func TestTopLimitAndOrder(t *testing.T) {
	r, _, _ := newTest(t)
	for i := 0; i < 30; i++ {
		for j := 0; j <= i; j++ {
			r.Record(Event{TS: base, Name: fmt.Sprintf("d%02d", i), Client: fmt.Sprintf("10.0.0.%d", i), Status: "ok"})
		}
	}
	r.Record(Event{TS: base, Name: "tie-b", Status: "ok"})
	r.Record(Event{TS: base, Name: "tie-a", Status: "ok"})
	s := summary(t, r, 24, base)
	if len(s.TopDomains) != 20 || len(s.TopClients) != 20 {
		t.Fatalf("lengths %d %d", len(s.TopDomains), len(s.TopClients))
	}
	if s.TopDomains[0].Name != "d29" || s.TopDomains[0].Count != 30 || s.TopDomains[19].Name != "d10" {
		t.Fatalf("order %+v", s.TopDomains)
	}
	for i := 1; i < len(s.TopDomains); i++ {
		if s.TopDomains[i].Count > s.TopDomains[i-1].Count {
			t.Fatal("not sorted")
		}
	}
	// Ties are ordered by name.
	got := ranked(map[string]*counter{"b": {count: 1}, "a": {count: 1}, "c": {count: 2}}, 0)
	if got[0].key != "c" || got[1].key != "a" || got[2].key != "b" {
		t.Fatalf("ranked %+v", got)
	}
}

func TestMemoryCapAndStoredTop(t *testing.T) {
	r, st, _ := newTest(t)
	const n = maxKeys + 50
	for i := 0; i < n; i++ {
		r.Record(Event{TS: base, Name: fmt.Sprintf("n%05d.example", i), Client: "10.0.0.1", Status: "ok"})
	}
	// An existing key keeps counting beyond the cap.
	for i := 0; i < 5; i++ {
		r.Record(Event{TS: base, Name: "n00000.example", Status: "ok"})
	}
	r.mu.Lock()
	b := r.buckets[baseHour()]
	keys := len(b.top[kindDomain])
	first := b.top[kindDomain]["n00000.example"].count
	_, over := b.top[kindDomain][fmt.Sprintf("n%05d.example", n-1)]
	r.mu.Unlock()
	if keys != maxKeys || first != 6 || over {
		t.Fatalf("keys=%d first=%d over=%v", keys, first, over)
	}
	s := summary(t, r, 24, base)
	if s.Totals.Queries != n+5 {
		t.Fatalf("totals must count everything: %d", s.Totals.Queries)
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	var stored int
	if err := st.DB.QueryRow(`SELECT COUNT(*) FROM stats_top WHERE kind = 'domain'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != storeTopN {
		t.Fatalf("stored domain keys %d, want %d", stored, storeTopN)
	}
	top, _ := st.LoadTop(kindDomain, 0, 1<<40, 1)
	if top[0].Key != "n00000.example" || top[0].Count != 6 {
		t.Fatalf("stored top %+v", top)
	}
}

func TestLimitTop(t *testing.T) {
	in := []store.TopEntry{
		{Kind: "a", Key: "x", Count: 1}, {Kind: "a", Key: "y", Count: 3}, {Kind: "a", Key: "z", Count: 2},
		{Kind: "b", Key: "x", Count: 1},
	}
	got := limitTop(in, 2)
	want := []store.TopEntry{{Kind: "a", Key: "y", Count: 3}, {Kind: "a", Key: "z", Count: 2}, {Kind: "b", Key: "x", Count: 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestRecentClients(t *testing.T) {
	r, st, _ := newTest(t)
	cur := baseHour()
	if err := st.SaveHour(store.HourStats{Hour: cur - 3*hourSec, Queries: 9}, []store.TopEntry{
		{Kind: kindClient, Key: "10.0.0.5", Count: 9},
		{Kind: kindClientBlocked, Key: "10.0.0.5", Count: 2},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveHour(store.HourStats{Hour: cur - 30*hourSec, Queries: 50}, []store.TopEntry{
		{Kind: kindClient, Key: "10.0.0.6", Count: 50},
	}); err != nil {
		t.Fatal(err)
	}
	r.Record(Event{TS: base, Client: "10.0.0.1", Name: "x", Status: "blocked"})
	r.Record(Event{TS: base, Client: "10.0.0.5", Name: "x", Status: "ok"})

	got, err := r.RecentClients(base.Add(-24*time.Hour), 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []ClientCount{
		{IP: "10.0.0.5", Count: 10, Blocked: 2, LastSeen: base.UnixMilli()},
		{IP: "10.0.0.1", Count: 1, Blocked: 1, LastSeen: base.UnixMilli()},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	got, _ = r.RecentClients(base.Add(-48*time.Hour), 1)
	if len(got) != 1 || got[0].IP != "10.0.0.6" {
		t.Fatalf("limit/longer window: %+v", got)
	}
	got, _ = r.RecentClients(base.Add(time.Hour), 10)
	if got == nil || len(got) != 0 {
		t.Fatalf("future since: %+v", got)
	}
}

func TestReset(t *testing.T) {
	r, st, _ := newTest(t)
	r.Record(Event{TS: base, Name: "a", Status: "ok"})
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	r.Record(Event{TS: base, Name: "b", Status: "ok"})
	if err := r.Reset(); err != nil {
		t.Fatal(err)
	}
	s := summary(t, r, 24, base)
	if s.Totals.Queries != 0 || len(s.TopDomains) != 0 {
		t.Fatalf("after reset %+v", s)
	}
	hs, _ := st.LoadHours(0, 1<<40)
	if len(hs) != 0 {
		t.Fatalf("store not cleared: %+v", hs)
	}
	r.Record(Event{TS: base, Name: "c", Status: "ok"})
	if s := summary(t, r, 24, base); s.Totals.Queries != 1 {
		t.Fatalf("record after reset: %+v", s.Totals)
	}
}

func TestRun(t *testing.T) {
	r, st, _ := newTest(t)
	r.flushEvery = 10 * time.Millisecond
	cur := baseHour()
	// Older than stats_days: pruned when Run starts.
	if err := st.SaveHour(store.HourStats{Hour: cur - 3*daySec, Queries: 1}, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveHour(store.HourStats{Hour: cur - daySec, Queries: 1}, nil); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.StatsDays = 2
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.Run(ctx, func() config.Settings { return cfg })
		close(done)
	}()
	r.Record(Event{TS: base, Name: "a", Status: "ok"})
	deadline := time.Now().Add(5 * time.Second)
	for {
		hs, _ := st.LoadHours(cur, cur+hourSec)
		if len(hs) == 1 && hs[0].Queries == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no periodic flush")
		}
		time.Sleep(5 * time.Millisecond)
	}
	hs, _ := st.LoadHours(0, cur)
	if len(hs) != 1 || hs[0].Hour != cur-daySec {
		t.Fatalf("prune: %+v", hs)
	}
	r.flushMu.Lock() // make sure no tick flushes the next record before shutdown
	r.Record(Event{TS: base, Name: "b", Status: "ok"})
	r.flushMu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	hs, _ = st.LoadHours(cur, cur+hourSec)
	if len(hs) != 1 || hs[0].Queries != 2 {
		t.Fatalf("final flush: %+v", hs)
	}
}

func TestConcurrent(t *testing.T) {
	r, _, c := newTest(t)
	var wg sync.WaitGroup
	const goroutines, per = 8, 500
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				r.Record(Event{TS: c.now(), Name: fmt.Sprintf("d%d.example", i%37), Client: fmt.Sprintf("10.0.0.%d", g), Status: "blocked", Upstream: "9.9.9.9", ElapsedMS: 1})
			}
		}(g)
	}
	stop := make(chan struct{})
	var bg sync.WaitGroup
	bg.Add(1)
	go func() {
		defer bg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := r.Flush(); err != nil {
				t.Error(err)
				return
			}
			if _, err := r.Summary(24, c.now()); err != nil {
				t.Error(err)
				return
			}
			if _, err := r.RecentClients(c.now().Add(-time.Hour), 10); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	wg.Wait()
	close(stop)
	bg.Wait()
	s := summary(t, r, 24, c.now())
	if s.Totals.Queries != goroutines*per || s.Totals.Blocked != goroutines*per {
		t.Fatalf("totals %+v", s.Totals)
	}
	if len(s.TopClients) != goroutines || s.TopClients[0].Count != per {
		t.Fatalf("clients %+v", s.TopClients)
	}
}

// The 30-day view uses local days: in Europe/Berlin a bar runs from local midnight to
// local midnight, 23 hours on the day summer time starts (29.03.2026) and 25 hours on the
// day it ends (25.10.2026). The API keeps UTC milliseconds.
func TestDailyBucketsFollowLocalTimeAcrossDST(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	at := func(y int, m time.Month, d, h, min int) time.Time { return time.Date(y, m, d, h, min, 0, 0, berlin) }
	utc := func(y int, m time.Month, d, h int) int64 { return time.Date(y, m, d, h, 0, 0, 0, time.UTC).UnixMilli() }

	tests := []struct {
		name   string
		now    time.Time
		day    time.Time // the day with the change
		start  int64     // its start in UTC ms
		next   int64     // start of the following day in UTC ms
		hours  int64     // its length
		events []time.Time
		want   map[int]int64 // series index (0 = 29 days ago) → queries
	}{
		{
			name: "summer time starts", now: at(2026, 3, 30, 12, 0), day: at(2026, 3, 29, 0, 0),
			start: utc(2026, 3, 28, 23), next: utc(2026, 3, 29, 22), hours: 23,
			events: []time.Time{
				at(2026, 3, 28, 23, 30), // 28.03. (22:30 UTC)
				at(2026, 3, 29, 0, 30),  // 29.03. although still the 28th in UTC
				at(2026, 3, 29, 1, 59),  // 29.03., the last minute before the clock jumps
				at(2026, 3, 29, 3, 0),   // 29.03., right after the jump
				at(2026, 3, 29, 23, 30), // 29.03. (21:30 UTC)
				at(2026, 3, 30, 0, 15),  // 30.03. although still the 29th in UTC
			},
			want: map[int]int64{27: 1, 28: 4, 29: 1},
		},
		{
			name: "summer time ends", now: at(2026, 10, 26, 12, 0), day: at(2026, 10, 25, 0, 0),
			start: utc(2026, 10, 24, 22), next: utc(2026, 10, 25, 23), hours: 25,
			events: []time.Time{
				at(2026, 10, 24, 23, 30),                       // 24.10. (21:30 UTC)
				at(2026, 10, 25, 0, 30),                        // 25.10. although still the 24th in UTC
				time.Date(2026, 10, 25, 0, 30, 0, 0, time.UTC), // 02:30 summer time (CEST)
				time.Date(2026, 10, 25, 1, 30, 0, 0, time.UTC), // 02:30 again, winter time (CET)
				at(2026, 10, 25, 23, 30),                       // 25.10. (22:30 UTC)
				at(2026, 10, 26, 0, 15),                        // 26.10. (23:15 UTC on the 25th)
			},
			want: map[int]int64{27: 1, 28: 4, 29: 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _, c := newTest(t)
			r.loc = berlin
			c.set(tt.now)
			for _, ts := range tt.events {
				r.Record(Event{TS: ts, Client: "192.168.1.20", Name: "example.org", Status: "ok"})
			}
			check := func(label string, r *Recorder) {
				s := summary(t, r, 720, tt.now)
				if s.Granularity != "day" || len(s.Series) != 30 {
					t.Fatalf("%s: %s %d", label, s.Granularity, len(s.Series))
				}
				if s.Series[28].T != tt.start || s.Series[29].T != tt.next {
					t.Fatalf("%s: day starts %s / %s, want %s / %s", label,
						time.UnixMilli(s.Series[28].T).UTC(), time.UnixMilli(s.Series[29].T).UTC(),
						time.UnixMilli(tt.start).UTC(), time.UnixMilli(tt.next).UTC())
				}
				if got := (s.Series[29].T - s.Series[28].T) / 3_600_000; got != tt.hours {
					t.Fatalf("%s: the day has %d hours, want %d", label, got, tt.hours)
				}
				// every bar starts at local midnight
				for i, p := range s.Series {
					if h, m, sec := time.UnixMilli(p.T).In(berlin).Clock(); h != 0 || m != 0 || sec != 0 {
						t.Fatalf("%s: bar %d starts at %02d:%02d local", label, i, h, m)
					}
				}
				var sum int64
				for i, p := range s.Series {
					if p.Queries != tt.want[i] {
						t.Errorf("%s: bar %d (%s) = %d, want %d", label, i, time.UnixMilli(p.T).In(berlin).Format("02.01."), p.Queries, tt.want[i])
					}
					sum += p.Queries
				}
				if sum != s.Totals.Queries || sum != int64(len(tt.events)) {
					t.Errorf("%s: series sum %d, totals %d, events %d", label, sum, s.Totals.Queries, len(tt.events))
				}
			}
			check("memory", r)
			// The same from the store (a restarted app).
			if err := r.Flush(); err != nil {
				t.Fatal(err)
			}
			r2 := New(r.st)
			r2.loc, r2.now = berlin, c.now
			check("store", r2)
		})
	}
}

// series[].cached: cache answers that were not blocked, in every window, never more than
// queries - blocked of the bar, and summing up to totals.cached.
func TestSeriesCached(t *testing.T) {
	r, st, _ := newTest(t)
	cur := baseHour()
	now := base
	rec := func(status string, cached bool) {
		r.Record(Event{TS: now, Client: "192.168.1.20", Name: "example.org", Status: status, Cached: cached})
	}
	rec("ok", true)       // counted
	rec("allowed", true)  // counted
	rec("ok", false)      // not cached
	rec("blocked", true)  // cached hit blocked by the CNAME check: not counted
	rec("blocked", false) // blocked
	// An hour stored by an older version that counted blocked cache hits: 3 queries,
	// 2 blocked, 3 cached → capped at 1.
	if err := st.SaveHour(store.HourStats{Hour: cur - 2*hourSec, Queries: 3, Blocked: 2, Cached: 3}, nil); err != nil {
		t.Fatal(err)
	}

	for _, hours := range []int{24, 168, 720} {
		s := summary(t, r, hours, now)
		var sum int64
		for i, p := range s.Series {
			if p.Cached > p.Queries-p.Blocked || p.Cached < 0 {
				t.Fatalf("%d: bar %d cached %d > queries %d - blocked %d", hours, i, p.Cached, p.Queries, p.Blocked)
			}
			sum += p.Cached
		}
		if sum != 3 || s.Totals.Cached != 3 {
			t.Errorf("%d: series cached %d, totals.cached %d, want 3 (2 now + 1 capped)", hours, sum, s.Totals.Cached)
		}
		last := s.Series[len(s.Series)-1]
		if hours != 720 && (last.Queries != 5 || last.Blocked != 2 || last.Cached != 2) {
			t.Errorf("%d: current hour %+v", hours, last)
		}
	}

	// The same after a flush, read from the store by a restarted recorder.
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	r2 := New(st)
	r2.loc, r2.now = time.UTC, r.now
	s := summary(t, r2, 24, now)
	if last := s.Series[23]; last.Cached != 2 || s.Totals.Cached != 3 {
		t.Fatalf("from store: last %+v, totals.cached %d", last, s.Totals.Cached)
	}

	// JSON: every point carries "cached" (additive field, also 0).
	raw, err := json.Marshal(s.Series[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"cached":0`) {
		t.Fatalf("point JSON %s", raw)
	}
}

// totals.local: answers from own zones and records (status rewrite) – SafeSearch answers
// have their own status and are not counted twice.
func TestTotalsLocal(t *testing.T) {
	r, st, _ := newTest(t)
	rec := func(status string) {
		r.Record(Event{TS: base, Client: "192.168.1.20", Name: "nas.home.lan", Status: status})
	}
	rec("rewrite")
	rec("rewrite")
	rec("safesearch")
	rec("ok")
	rec("blocked")
	// An hour stored before the column existed reads as local 0.
	if err := st.SaveHour(store.HourStats{Hour: baseHour() - 3*hourSec, Queries: 4, SafeSearch: 1}, nil); err != nil {
		t.Fatal(err)
	}
	check := func(label string, r *Recorder) {
		for _, hours := range []int{24, 168, 720} {
			s := summary(t, r, hours, base)
			if s.Totals.Local != 2 || s.Totals.SafeSearch != 2 || s.Totals.Queries != 9 {
				t.Errorf("%s %d: %+v", label, hours, s.Totals)
			}
		}
	}
	check("memory", r)
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	r2 := New(st)
	r2.loc, r2.now = time.UTC, r.now
	check("store", r2)

	raw, err := json.Marshal(Totals{})
	if err != nil || !strings.Contains(string(raw), `"local":0`) {
		t.Fatalf("totals JSON %s %v", raw, err)
	}
}

// Country numbers come out the same from memory and, after a flush, from the store; all
// countries are kept per hour (not only the top storeTopN), and 7/30 days include them.
func TestCountriesStored(t *testing.T) {
	r, st, _ := newTest(t)
	codes := []string{}
	for i := 0; i < 150; i++ { // more countries than storeTopN
		codes = append(codes, fmt.Sprintf("C%03d", i))
	}
	r.Record(Event{TS: base, Client: "192.168.1.20", Status: "ok", Countries: codes})
	r.Record(Event{TS: base, Client: "192.168.1.21", Status: "blocked_country", Countries: []string{"RU"}})
	r.Record(Event{TS: base, Client: "192.168.1.21", Status: "ok", Countries: []string{"DE"}, Removed: map[string]int{"RU": 3}})
	r.Record(Event{TS: base, Client: "192.168.1.22", Status: "ok", Unknown: true})
	check := func(label string, r *Recorder) {
		for _, hours := range []int{24, 168, 720} {
			c, err := r.Countries(hours, base)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Countries) != 152 || c.Unknown != 1 {
				t.Fatalf("%s %d: %d countries, unknown %d", label, hours, len(c.Countries), c.Unknown)
			}
			byCode := map[string]CountryDetail{}
			for _, d := range c.Countries {
				byCode[d.Code] = d
			}
			if ru := byCode["RU"]; ru.Count != 1 || ru.Blocked != 1 || ru.Removed != 3 || ru.Clients != 1 {
				t.Errorf("%s %d: RU %+v", label, hours, ru)
			}
			s := summary(t, r, hours, base)
			if s.Totals.CountryBlocked != 1 || s.Totals.Blocked != 1 || len(s.TopCountries) != summaryTopN {
				t.Errorf("%s %d: totals %+v, %d top countries", label, hours, s.Totals, len(s.TopCountries))
			}
		}
	}
	check("memory", r)
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	r2 := New(st)
	r2.loc, r2.now = time.UTC, r.now
	check("store", r2)
}

// List-blocked queries count in the hour of the original query (the background lookup can
// be late), countries sort by count + list_blocked, a country with only blocked names has
// count 0, and unknown_blocked / list_blocked_known add up – from memory and the store.
func TestListBlockedCountries(t *testing.T) {
	r, st, _ := newTest(t)
	r.Record(Event{TS: base, Client: "192.168.1.20", Status: "ok", Countries: []string{"DE"}})
	r.Record(Event{TS: base, Client: "192.168.1.20", Status: "ok", Countries: []string{"DE"}})
	earlier := base.Add(-2 * time.Hour)
	for range 3 {
		r.RecordListBlocked(earlier, "CN") // only blocked names point to CN
	}
	r.RecordListBlocked(base, "DE")
	r.RecordListBlocked(earlier, "")
	r.RecordListBlocked(base, "")
	check := func(label string, r *Recorder) {
		c, err := r.Countries(24, base)
		if err != nil {
			t.Fatal(err)
		}
		want := []CountryDetail{
			{CountryCount: CountryCount{Code: "CN", ListBlocked: 3}},
			{CountryCount: CountryCount{Code: "DE", Count: 2, ListBlocked: 1}, Clients: 1},
		}
		if !slices.Equal(c.Countries, want) || c.UnknownBlocked != 2 {
			t.Fatalf("%s: %+v unknown_blocked %d", label, c.Countries, c.UnknownBlocked)
		}
		s := summary(t, r, 24, base)
		if s.Totals.UnknownBlocked != 2 || s.Totals.ListBlockedKnown != 4 || len(s.TopCountries) != 2 || s.TopCountries[0].Code != "CN" {
			t.Fatalf("%s: totals %+v top %+v", label, s.Totals, s.TopCountries)
		}
		// the hour of the original query
		hourOfCN := hourOf(earlier.Unix())
		var inHour int64
		for _, p := range s.Series {
			if p.T == hourOfCN*1000 {
				inHour = p.Queries
			}
		}
		if inHour != 0 {
			t.Fatalf("%s: background counts must not add client queries", label)
		}
	}
	check("memory", r)
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	r2 := New(st)
	r2.loc, r2.now = time.UTC, r.now
	check("store", r2)
	hours, err := st.LoadHours(hourOf(earlier.Unix()), hourOf(earlier.Unix())+hourSec)
	if err != nil || len(hours) != 1 || hours[0].UnknownBlocked != 1 {
		t.Fatalf("stored hour of the original query: %+v %v", hours, err)
	}
}

// Split lists: allowed | blocked for domains, clients and countries, computed from all keys
// (not the lists cut at 20), blocked_country counts as blocked, empty lists are [].
func TestSplitTops(t *testing.T) {
	r, st, _ := newTest(t)
	empty := summary(t, r, 24, base)
	raw, _ := json.Marshal(empty)
	for _, k := range []string{"top_allowed", "top_clients_allowed", "top_clients_blocked", "top_countries_allowed", "top_countries_blocked"} {
		if !strings.Contains(string(raw), `"`+k+`":[]`) {
			t.Fatalf("%s not [] in %s", k, raw)
		}
	}
	// An old hour (before 1.4.0): domains and blocked names, but no "allowed" kind.
	if err := st.SaveHour(store.HourStats{Hour: baseHour() - 3*hourSec, Queries: 5}, []store.TopEntry{
		{Kind: kindDomain, Key: "old.example", Count: 5}, {Kind: kindClient, Key: "192.168.1.99", Count: 5}}); err != nil {
		t.Fatal(err)
	}
	ev := func(client, name, status string, countries ...string) {
		r.Record(Event{TS: base, Client: client, Name: name, Status: status, Countries: countries})
	}
	// 25 allowed names with 1..25 queries: only the 20 biggest are listed
	for i := 1; i <= 25; i++ {
		for range i {
			ev("192.168.1.10", fmt.Sprintf("a%02d.example", i), "ok", "DE")
		}
	}
	// client .20: many queries, mostly blocked; client .30: fewer, all allowed
	for range 40 {
		ev("192.168.1.20", "ads.example", "blocked")
	}
	for range 5 {
		ev("192.168.1.20", "page.example", "ok", "US")
	}
	for range 30 {
		ev("192.168.1.30", "news.example", "allowed", "FR")
	}
	for range 3 {
		ev("192.168.1.30", "ru.example", "blocked_country", "RU")
	}
	r.RecordListBlocked(base, "CN")

	s := summary(t, r, 24, base)
	if len(s.TopAllowed) != 20 || s.TopAllowed[0].Name != "news.example" || s.TopAllowed[0].Count != 30 || s.TopAllowed[1].Name != "a25.example" {
		t.Fatalf("top_allowed %+v", s.TopAllowed)
	}
	for _, n := range s.TopAllowed {
		if n.Name == "ads.example" || n.Name == "ru.example" || n.Name == "old.example" {
			t.Fatalf("blocked or old name in top_allowed: %+v", n)
		}
	}
	if s.TopBlocked[0].Name != "ads.example" || len(s.TopBlocked) != 2 {
		t.Fatalf("top_blocked unchanged: %+v", s.TopBlocked)
	}
	// .10: 325 allowed; .30: 30 allowed (33 total); .20: 5 allowed (45 total); old .99: 5
	ips := func(l []ClientCount) (out []string) {
		for _, c := range l {
			out = append(out, fmt.Sprintf("%s:%d/%d", c.IP, c.Count, c.Blocked))
		}
		return out
	}
	if got := ips(s.TopClientsAllowed); !slices.Equal(got, []string{"192.168.1.10:325/0", "192.168.1.30:33/3", "192.168.1.20:45/40", "192.168.1.99:5/0"}) {
		t.Fatalf("top_clients_allowed %v", got)
	}
	if got := ips(s.TopClientsBlocked); !slices.Equal(got, []string{"192.168.1.20:45/40", "192.168.1.30:33/3"}) {
		t.Fatalf("top_clients_blocked %v", got)
	}
	codes := func(l []CountryCount) (out []string) {
		for _, c := range l {
			out = append(out, c.Code)
		}
		return out
	}
	// RU: blocked == count (every answer blocked by the country filter) → only in the blocked list
	if got := codes(s.TopCountriesAllowed); !slices.Equal(got, []string{"DE", "FR", "US"}) {
		t.Fatalf("top_countries_allowed %v", got)
	}
	for _, c := range s.TopCountriesBlocked {
		if c.Code == "RU" && (c.Count != 3 || c.Blocked != 3) {
			t.Fatalf("RU %+v", c)
		}
	}
	if got := codes(s.TopCountriesBlocked); !slices.Equal(got, []string{"RU", "CN"}) {
		t.Fatalf("top_countries_blocked %v", got)
	}
}

// A restart within an hour continues that hour: the counts from before the restart stay
// in the summary and in the store, also after the next flush.
func TestRestartKeepsCurrentHour(t *testing.T) {
	r, st, c := newTest(t)
	for range 100 {
		r.Record(Event{TS: c.now(), Client: "192.0.2.1", Name: "a.example", Status: "ok", Upstream: "192.0.2.53"})
	}
	r.Record(Event{TS: c.now(), Client: "192.0.2.2", Name: "ads.example", Status: "blocked"})
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	restart := func() *Recorder {
		r := New(st)
		r.loc, r.now = time.UTC, c.now
		if err := r.Resume(); err != nil {
			t.Fatal(err)
		}
		return r
	}

	c.add(5 * time.Minute)
	r2 := restart()
	if s := summary(t, r2, 24, c.now()); s.Totals.Queries != 101 || s.Totals.Blocked != 1 {
		t.Fatalf("after the restart: %+v", s.Totals)
	}
	r2.Record(Event{TS: c.now(), Client: "192.0.2.1", Name: "a.example", Status: "ok", Upstream: "192.0.2.53"})
	if err := r2.Flush(); err != nil {
		t.Fatal(err)
	}
	s := summary(t, restart(), 24, c.now())
	if s.Totals.Queries != 102 || s.Totals.Blocked != 1 || len(s.TopDomains) == 0 || s.TopDomains[0].Count != 101 ||
		len(s.TopBlocked) != 1 || len(s.TopClients) != 2 || s.TopClients[0].Count != 101 {
		t.Fatalf("stored after the next flush: %+v %+v %+v %+v", s.Totals, s.TopDomains, s.TopBlocked, s.TopClients)
	}

	// The previous hour is complete in the store; a late event for an older hour after a
	// restart must not replace it either.
	hour := baseHour()
	c.set(time.Unix(hour+hourSec+2*60, 0))
	r3 := restart()
	r3.Record(Event{TS: time.Unix(hour-hourSec, 0), Name: "late.example", Status: "ok"})
	r3.Record(Event{TS: c.now(), Name: "b.example", Status: "ok"})
	c.add(10 * time.Minute)
	if err := r3.Flush(); err != nil {
		t.Fatal(err)
	}
	hs, _ := st.LoadHours(hour-hourSec, hour+2*hourSec)
	if len(hs) != 2 || hs[0].Hour != hour || hs[0].Queries != 103 || hs[1].Queries != 1 {
		t.Fatalf("stored hours: %+v", hs)
	}
}
