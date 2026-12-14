package netguard

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

func TestGate(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	stop := Observe(func(op, network, addr string) {
		mu.Lock()
		seen = append(seen, op+" "+network+" "+addr)
		mu.Unlock()
	})
	defer stop()

	// open: the operations work (local addresses only)
	ln, err := Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	c, err := DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	Close()
	defer Open()
	if !Closed() {
		t.Fatal("not closed")
	}
	ctx := context.Background()
	checks := map[string]error{}
	_, checks["dial"] = DialContext(ctx, "tcp", ln.Addr().String())
	_, checks["listen"] = Listen("tcp", "127.0.0.1:0")
	_, checks["listen packet"] = ListenPacket("udp", "127.0.0.1:0")
	_, checks["udp"] = ListenUDP("udp", netip.MustParseAddrPort("192.0.2.1:853"))
	_, checks["lookup"] = LookupNetIP(ctx, "ip", "example.com")
	for name, err := range checks {
		if !errors.Is(err, ErrClosed) {
			t.Errorf("%s while closed: %v", name, err)
		}
	}

	// HTTP: the request does not reach the server
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer srv.Close()
	for name, c := range map[string]*http.Client{
		"client":    HTTPClient(0),
		"transport": {Transport: Transport(http.DefaultTransport)},
	} {
		resp, err := c.Post(srv.URL, "text/plain", io.NopCloser(strings.NewReader("x")))
		if err == nil {
			resp.Body.Close()
		}
		if !errors.Is(err, ErrClosed) {
			t.Errorf("%s while closed: %v", name, err)
		}
	}
	if hits != 0 {
		t.Errorf("server reached %d times", hits)
	}

	stop()
	_, _ = DialContext(ctx, "tcp", "192.0.2.1:53") // no longer observed (and closed)
	mu.Lock()
	defer mu.Unlock()
	want := []string{"listen tcp 127.0.0.1:0", "dial tcp " + ln.Addr().String(), "dial tcp " + ln.Addr().String(),
		"listen tcp 127.0.0.1:0", "listen udp 127.0.0.1:0", "dial udp 192.0.2.1:853", "lookup ip example.com"}
	if len(seen) < len(want) {
		t.Fatalf("observed %q", seen)
	}
	got := map[string]int{}
	for _, s := range seen {
		got[s]++
	}
	for _, w := range want {
		if got[w] == 0 {
			t.Errorf("not observed: %q (all: %q)", w, seen)
		}
	}
	if got["http tcp "+strings.TrimPrefix(srv.URL, "http://")] != 2 {
		t.Errorf("http attempts not observed: %q", seen)
	}
	if strings.Contains(strings.Join(seen, "\n"), "192.0.2.1:53") {
		t.Error("observed after stop")
	}
}
