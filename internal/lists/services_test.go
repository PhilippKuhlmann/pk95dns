package lists

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"pk95dns/internal/filter"
)

func TestServiceLists(t *testing.T) {
	var asked atomic.Int32
	var body atomic.Value
	body.Store("||adult.example^\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		if body.Load() == "" {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer srv.Close()
	dir := t.TempDir()
	eng := filter.NewEngine()
	blocked := func(name string) bool {
		return eng.Check(filter.Request{Name: name, QType: dns.TypeA, Services: []string{"porn"}}).Action == filter.Block
	}
	s := NewServiceLists(eng, dir, "test", srv.Client())
	s.urls = map[string]string{"porn": srv.URL}
	now := time.Now()
	s.now = func() time.Time { return now }
	// round does what Run does in one turn.
	round := func() {
		s.Load()
		for _, id := range s.inUse() {
			if s.due(id, 24) {
				s.update(context.Background(), id)
			}
		}
	}

	s.Use([]string{"tiktok"})
	round()
	if asked.Load() != 0 || len(s.State()) != 0 {
		t.Fatalf("a list nobody uses was downloaded: %d, %v", asked.Load(), s.State())
	}

	body.Store("") // the first download fails: nothing breaks, and it is not tried again at once
	s.Use([]string{"tiktok", "porn"})
	round()
	round()
	if st := s.State()["porn"]; asked.Load() != 1 || st.LastError != "HTTP 502" || st.Rules != 0 {
		t.Fatalf("after a failed download: %d, %+v", asked.Load(), st)
	}
	body.Store("||adult.example^\n")
	now = now.Add(2 * time.Hour)
	round()
	if st := s.State()["porn"]; !blocked("www.adult.example") || st.LastError != "" || st.Rules != 1 || st.UpdatedAt == 0 {
		t.Fatalf("after the download: %+v", st)
	}

	body.Store("<html>") // broken content never replaces the good copy
	now = now.Add(25 * time.Hour)
	round()
	if st := s.State()["porn"]; !blocked("adult.example") || st.LastError == "" || st.Rules != 1 {
		t.Fatalf("after a broken download: %+v", st)
	}

	s.Use(nil)
	round()
	if blocked("adult.example") {
		t.Fatal("still loaded although nobody uses it")
	}

	// after a restart the copy is there before the first query
	eng = filter.NewEngine()
	s = NewServiceLists(eng, dir, "test", srv.Client())
	s.Use([]string{"porn"})
	s.Load()
	if !blocked("adult.example") {
		t.Fatal("not loaded from the local copy")
	}
	if _, err := os.Stat(s.path("porn")); err != nil {
		t.Fatal(err)
	}
}

func TestServiceListsRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("||adult.example^")) }))
	defer srv.Close()
	s := NewServiceLists(filter.NewEngine(), t.TempDir(), "test", srv.Client())
	s.urls = map[string]string{"porn": srv.URL}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, func() int { return 0 }); close(done) }()
	s.Use([]string{"porn"})
	for end := time.Now().Add(5 * time.Second); s.State()["porn"].Rules != 1; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("blocking a service does not load its list")
		}
	}
	cancel()
	<-done
}
