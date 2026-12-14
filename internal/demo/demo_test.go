package demo

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"pk95dns/internal/config"
	"pk95dns/internal/dnsserver"
	"pk95dns/internal/netguard"
	"pk95dns/internal/stats"
	"pk95dns/internal/store"
	"pk95dns/internal/upstream"
)

func TestEnabled(t *testing.T) {
	for _, v := range []string{"1", "true", "TRUE", "Yes", "on", " ON "} {
		if !Enabled(v) {
			t.Errorf("Enabled(%q) = false", v)
		}
	}
	for _, v := range []string{"", "0", "false", "no", "off", "demo", "2"} {
		if Enabled(v) {
			t.Errorf("Enabled(%q) = true", v)
		}
	}
}

// noNetwork fails the test on any attempt to use the network (internal/netguard).
func noNetwork(t *testing.T) {
	t.Helper()
	netguard.Close()
	stop := netguard.Observe(func(op, network, addr string) {
		t.Errorf("network used: %s %s %s", op, network, addr)
	})
	t.Cleanup(func() {
		stop()
		netguard.Open()
	})
}

func TestSampleSettingsValid(t *testing.T) {
	s := sampleSettings()
	if f := s.Validate(); len(f) > 0 {
		t.Fatalf("sample settings invalid: %v", f)
	}
	if _, err := upstream.NewRouter(upstream.Config{Upstreams: s.Upstreams, Fallback: s.Fallback, Bootstrap: s.Bootstrap}); err != nil {
		t.Fatalf("upstreams: %v", err)
	}
}

func TestSeed(t *testing.T) {
	noNetwork(t)
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "pk95dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 3, 10, 10, 30, 0, 0, location) // a Tuesday in office hours
	d := New(now)
	if err := d.Seed(st, stats.New(st), dir); err != nil {
		t.Fatal(err)
	}

	u, err := st.UserByName(User)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(Password)) != nil {
		t.Fatalf("demo user: %+v %v", u, err)
	}
	if n, _ := st.UserCount(); n != 1 {
		t.Errorf("users = %d", n)
	}
	s, err := st.LoadSettings()
	if err != nil || !s.EncryptedOnly || len(s.Conditional) != 2 || s.Geo.Mode != config.GeoBlock {
		t.Errorf("settings %+v %v", s, err)
	}

	ls, _ := st.Lists()
	if len(ls) != len(sampleLists) {
		t.Fatalf("lists = %d", len(ls))
	}
	for _, l := range ls {
		sl := sampleLists[l.ID-1]
		if l.Name != sl.name || l.RuleCount != sl.rules || l.Enabled != sl.enabled {
			t.Errorf("list %d = %+v", l.ID, l)
		}
		_, err := os.Stat(filepath.Join(dir, "lists", strconv.FormatInt(l.ID, 10)+".txt"))
		if l.Enabled != (err == nil) {
			t.Errorf("list %d file: %v", l.ID, err)
		}
	}
	if rules, _ := st.CustomRules(); rules != customRules {
		t.Error("custom rules differ")
	}
	zs, _ := st.Zones()
	if len(zs) != 1 || zs[0].Name != zoneName || !strings.HasPrefix(strconv.FormatUint(uint64(zs[0].Serial), 10), "20260308") {
		t.Errorf("zones %+v", zs)
	}
	recs, _ := st.Records(store.RecordFilter{})
	if len(recs) != len(sampleRecords) {
		t.Errorf("records = %d, want %d", len(recs), len(sampleRecords))
	}
	cs, _ := st.Clients()
	if len(cs) != len(sampleClients) {
		t.Errorf("clients = %d", len(cs))
	}

	// 30 days of statistics, the current hour still open
	cur := hourStart(now)
	hs, err := st.LoadHours(cur-statsDays*24*3600, cur+3600)
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) != statsDays*24 {
		t.Errorf("hours = %d", len(hs))
	}
	var day, week store.HourStats
	for _, h := range hs {
		if h.Hour >= cur-24*3600 {
			day.Queries += h.Queries
			day.Blocked += h.Blocked
		}
		if h.Hour >= cur-7*24*3600 {
			week.Queries += h.Queries
		}
		if h.Hour >= cur {
			t.Errorf("hour %d not finished", h.Hour)
		}
	}
	// Core's demo: some 60 000 queries a working day, 15 to 17 percent blocked
	if day.Queries < 30000 || day.Queries > 90000 {
		t.Errorf("24 h queries = %d", day.Queries)
	}
	if pct := float64(day.Blocked) / float64(day.Queries); pct < 0.12 || pct > 0.2 {
		t.Errorf("24 h blocked = %.3f", pct)
	}
	if week.Queries < 5*day.Queries/2 || week.Queries > 7*day.Queries {
		t.Errorf("7 days = %d (24 h %d)", week.Queries, day.Queries)
	}
	if cs := d.CacheStats(); cs.Hits == 0 || cs.Misses == 0 || cs.Entries != 6824 {
		t.Errorf("cache %+v", cs)
	}
	h := d.Health(s)
	if len(h) != 2 || h[0].AvgMS != 15.6 || h[1].AvgMS != 11.9 || h[0].Queries <= h[1].Queries || !h[0].OK {
		t.Errorf("health %+v", h)
	}
}

func TestFetchList(t *testing.T) {
	noNetwork(t)
	listDelay = 0
	d := New(time.Now())
	l := store.List{ID: 1, Name: sampleLists[0].name, URL: sampleLists[0].url}
	data, n1, err := d.FetchList(context.Background(), l)
	if err != nil || !strings.Contains(string(data), "||doubleclick.net^") {
		t.Fatalf("%q %v", data, err)
	}
	_, n2, _ := d.FetchList(context.Background(), l)
	if n1 == n2 || n1 < sampleLists[0].rules-500 || n1 > sampleLists[0].rules+500 {
		t.Errorf("rule counts %d, %d (sample %d)", n1, n2, sampleLists[0].rules)
	}
	data, n, err := d.FetchList(context.Background(), store.List{Name: "Neu", URL: "https://lists.example.com/hosts.txt"})
	if err != nil || n < 20000 || !strings.Contains(string(data), "example.com") {
		t.Errorf("unknown list: %d %v", n, err)
	}
}

func TestTestUpstream(t *testing.T) {
	noNetwork(t)
	d := New(time.Now())
	for _, addr := range []string{"https://dns.example.com/dns-query", "tls://dns.example.com", "192.0.2.53"} {
		rtt, err := d.TestUpstream(context.Background(), addr, nil, time.Second)
		if err != nil || rtt < 7*time.Millisecond || rtt > 24*time.Millisecond {
			t.Errorf("%s: %v %v", addr, rtt, err)
		}
	}
	if _, err := d.TestUpstream(context.Background(), "nonsense://x", nil, time.Second); err == nil {
		t.Error("invalid address accepted")
	}
}

func TestDecide(t *testing.T) {
	d := New(time.Now())
	s := sampleSettings()
	env := Env{
		Check: func(name string, _ uint16, _ string) dnsserver.CheckResult {
			if name == "www.googletagmanager.com" {
				return dnsserver.CheckResult{Status: "blocked", Reason: "list", Rule: "||googletagmanager.com^", ListID: 1}
			}
			return dnsserver.CheckResult{Status: "ok"}
		},
		ClientName:  func(string) string { return "" },
		DisplayName: func(ip string) string { return "host-" + ip },
		Settings:    func() config.Settings { return s },
	}
	r := rngFor("test")
	seen := map[string]int{}
	for i := 0; i < 3000; i++ {
		dr := newDraft(r, d.start.Add(-time.Duration(i)*time.Second), d.downAt)
		q, ev, _, _ := d.decide(env, s, dr)
		seen[q.Status]++
		if q.Status != ev.Status || q.Name != ev.Name {
			t.Fatalf("query %+v event %+v", q, ev)
		}
		switch q.Status {
		case "blocked":
			if q.Answer != "0.0.0.0" && q.Answer != "::" {
				t.Errorf("blocked answer %q", q.Answer)
			}
		case "ok":
			if q.Answer == "" && q.QType != "HTTPS" {
				t.Errorf("no answer: %+v", q)
			}
		}
	}
	for _, want := range []string{"ok", "blocked", "blocked_country", "refused"} {
		if seen[want] == 0 {
			t.Errorf("no %s queries: %v", want, seen)
		}
	}
}
