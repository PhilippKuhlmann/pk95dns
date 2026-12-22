package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"pk95dns/internal/config"
	"pk95dns/internal/demo"
	"pk95dns/internal/netguard"
	"pk95dns/internal/store"
)

// How the demo tests make sure nothing goes out: every connection, listener and name lookup
// of PK95 DNS goes through internal/netguard (TestNoNetworkAroundTheGate there fails on any
// code that goes around it). The tests here watch the gate (netguard.Observe) and fail on
// any attempt at all while the demo runs, whether or not the gate would have let it through.
// On top, the DNS port of the configuration stays free.

// freePort returns a local port that is free for TCP and UDP right now.
func freePort(t *testing.T) string {
	t.Helper()
	for i := 0; i < 20; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		if pc, err := net.ListenPacket("udp", addr); err == nil {
			pc.Close()
			return addr
		}
	}
	t.Fatal("no free port")
	return ""
}

// portFree reports whether nothing listens on addr (TCP and UDP).
func portFree(addr string) bool {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	ln.Close()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	pc.Close()
	return true
}

// watchGate fails the test on any attempt to use the network through netguard.
func watchGate(t *testing.T) {
	t.Helper()
	var mu sync.Mutex
	stop := netguard.Observe(func(op, network, addr string) {
		mu.Lock()
		defer mu.Unlock()
		t.Errorf("network used in demo mode: %s %s %s", op, network, addr)
	})
	t.Cleanup(stop)
}

// demoRun is one run of the demo through Run (the real wiring).
type demoRun struct {
	t      *testing.T
	base   string
	client *http.Client
	csrf   string
	cancel context.CancelFunc
	done   chan error
}

// startDemo runs the demo on a free port. freePort releases the port before Run binds it,
// so a test of another package running at the same time may take it in between: the run
// counts as started only when this server answers (its security headers), and a run that
// could not bind is tried again on another port.
func startDemo(t *testing.T, cfg Config) *demoRun {
	t.Helper()
	for attempt := 1; ; attempt++ {
		r, err := tryStartDemo(t, cfg)
		if err == nil {
			t.Cleanup(func() { r.stop() })
			return r
		}
		if attempt == 5 {
			t.Fatal(err)
		}
		t.Logf("demo start, attempt %d: %v", attempt, err)
	}
}

func tryStartDemo(t *testing.T, cfg Config) (*demoRun, error) {
	t.Helper()
	cfg.Listen = freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	r := &demoRun{t: t, base: "http://" + cfg.Listen, cancel: cancel, done: make(chan error, 1)}
	jar, _ := cookiejar.New(nil)
	r.client = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	go func() { r.done <- Run(ctx, cfg) }()
	deadline := time.Now().Add(60 * time.Second)
	for {
		select {
		case err := <-r.done:
			cancel()
			return nil, fmt.Errorf("Run ended: %v", err)
		default:
		}
		if resp, err := http.Get(r.base + "/core/health"); err == nil {
			resp.Body.Close()
			if resp.Header.Get("X-Frame-Options") == "DENY" && strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
				return r, nil
			}
		}
		if time.Now().After(deadline) {
			r.stop()
			t.Fatal("demo did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (r *demoRun) stop() {
	if r.cancel == nil {
		return
	}
	r.cancel()
	r.cancel = nil
	select {
	case err := <-r.done:
		if err != nil {
			r.t.Errorf("Run: %v", err)
		}
	case <-time.After(30 * time.Second):
		r.t.Fatal("demo did not stop")
	}
}

func (r *demoRun) do(method, path string, body any) (int, string) {
	r.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, r.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.csrf != "" {
		req.Header.Set("X-CSRF-Token", r.csrf)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

var (
	loginToken = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	pageToken  = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)">`)
)

// login signs in through the login form, as the browser does.
func (r *demoRun) login(user, password string) int {
	r.t.Helper()
	code, page := r.do("GET", "/login", nil)
	m := loginToken.FindStringSubmatch(page)
	if code != 200 || m == nil {
		r.t.Fatalf("login page %d", code)
	}
	resp, err := r.client.PostForm(r.base+"/login", url.Values{"username": {user}, "password": {password}, "csrf_token": {m[1]}})
	if err != nil {
		r.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusSeeOther {
		_, page := r.do("GET", "/", nil)
		if m := pageToken.FindStringSubmatch(page); m != nil {
			r.csrf = m[1]
		}
	}
	return resp.StatusCode
}

func (r *demoRun) json(path string, v any) {
	r.t.Helper()
	code, body := r.do("GET", path, nil)
	if code != 200 {
		r.t.Fatalf("%s: %d %s", path, code, body)
	}
	if err := json.Unmarshal([]byte(body), v); err != nil {
		r.t.Fatalf("%s: %v", path, err)
	}
}

// demoConfig is a demo configuration: the data dir exists and is empty, the DNS port is a
// free local one, the country database download is allowed (the demo must not use it).
func demoConfig(t *testing.T) Config {
	cfg := testConfig(t, false)
	cfg.Demo = true
	cfg.NoGeoDownload = false
	cfg.DNSListen = freePort(t)
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func dirState(t *testing.T, dir string) string {
	t.Helper()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return fi.ModTime().String() + " " + strings.Join(names, ",")
}

func TestDemoMode(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp) // os.MkdirTemp: the demo's directory goes here
	watchGate(t)
	cfg := demoConfig(t)
	before := dirState(t, cfg.DataDir)

	r := startDemo(t, cfg)
	if !netguard.Closed() {
		t.Error("network gate open in demo mode")
	}
	if !portFree(cfg.DNSListen) {
		t.Errorf("DNS port %s in use", cfg.DNSListen)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "pk95dns-demo-") {
		t.Errorf("demo directory: %v", entries)
	}

	// login: the demo user; the login page shows it
	code, page := r.do("GET", "/login", nil)
	if code != 200 || !strings.Contains(page, "data-demo-login") || !strings.Contains(page, "pk95-demo-2026") {
		t.Errorf("login page %d without the demo login", code)
	}
	if code := r.login("admin", "pk95-demo-2026"); code == http.StatusSeeOther {
		t.Error("admin login works in the demo")
	}
	if code := r.login(demo.User, demo.Password); code != http.StatusSeeOther {
		t.Fatalf("demo login: %d", code)
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "initial-admin-password")); err == nil {
		t.Error("initial-admin-password written")
	}

	// every page, with the banner
	for _, p := range []string{"/", "/log", "/lists", "/rules", "/records", "/services", "/countries", "/clients", "/settings", "/account"} {
		code, body := r.do("GET", p, nil)
		if code != 200 || !strings.Contains(body, "data-demo-banner") {
			t.Errorf("%s: %d, banner %v", p, code, strings.Contains(body, "data-demo-banner"))
		}
	}

	// the main API endpoints answer with the sample data
	var status struct {
		DNS struct {
			Listen string `json:"listen"`
			UDP    bool   `json:"udp"`
		} `json:"dns"`
		Upstreams []struct {
			Address string `json:"address"`
			OK      bool   `json:"ok"`
		} `json:"upstreams"`
	}
	r.json("/api/status", &status)
	if status.DNS.Listen != "0.0.0.0:53" || !status.DNS.UDP || len(status.Upstreams) != 2 || !status.Upstreams[0].OK {
		t.Errorf("status %+v", status)
	}
	for _, hours := range []string{"24", "168", "720"} {
		var st struct {
			Totals struct {
				Queries int64 `json:"queries"`
				Blocked int64 `json:"blocked"`
			} `json:"totals"`
			TopDomains []any `json:"top_domains"`
			TopClients []any `json:"top_clients"`
		}
		r.json("/api/stats?hours="+hours, &st)
		if st.Totals.Queries < 20000 || st.Totals.Blocked == 0 || len(st.TopDomains) == 0 || len(st.TopClients) == 0 {
			t.Errorf("stats %sh: %+v", hours, st.Totals)
		}
	}
	var qlog struct {
		Items []store.Query `json:"items"`
	}
	r.json("/api/querylog?limit=50", &qlog)
	if len(qlog.Items) != 50 || time.Since(time.UnixMilli(qlog.Items[0].TS)) > 10*time.Minute {
		t.Errorf("query log: %d entries", len(qlog.Items))
	}
	var ls []store.List
	r.json("/api/lists", &ls)
	if len(ls) != 6 || ls[0].RuleCount == 0 {
		t.Fatalf("lists %+v", ls)
	}
	for _, p := range []string{"/api/lists/catalog", "/api/rules", "/api/zones", "/api/records", "/api/rewrites",
		"/api/services", "/api/geo", "/api/countries?hours=24", "/api/clients", "/api/settings", "/api/me",
		"/api/check?name=www.tiktok.com&client=192.168.10.150", "/account/passkeys"} {
		if code, body := r.do("GET", p, nil); code != 200 || len(body) < 2 {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	var geo struct {
		Available bool `json:"available"`
	}
	r.json("/api/geo", &geo)
	if !geo.Available {
		t.Error("countries not available")
	}

	// read-only: changes answer the exact demo error (every route: TestDemoReadOnly in
	// internal/api), the upstream test answers from inside
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/password", map[string]string{"current": demo.Password, "new": "another-password-456"}},
		{"GET", "/account/passkeys/options", nil},
		{"POST", "/account/passkeys", map[string]string{}},
		{"POST", "/api/lists/1/refresh", map[string]any{}},
		{"DELETE", "/api/lists/1", map[string]any{}},
		{"PUT", "/api/rules", map[string]string{"text": "||demo-change.example.com^"}},
		{"POST", "/api/clients", map[string]any{"name": "Besucher", "ids": []string{"192.0.2.10"}, "use_global_settings": true, "use_global_services": true}},
		{"POST", "/api/protection", map[string]any{"enabled": false}},
		{"DELETE", "/api/querylog", map[string]any{}},
	} {
		code, body := r.do(c.method, c.path, c.body)
		if code != 403 || strings.TrimSpace(body) != `{"error":"In der Demo nicht möglich."}` {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, body)
		}
	}
	code, body := r.do("POST", "/api/upstreams/test", map[string]any{"upstreams": []string{"https://dns.quad9.net/dns-query"}})
	if code != 200 || !strings.Contains(body, `"ok":true`) {
		t.Errorf("upstream test: %d %s", code, body)
	}

	// the live traffic keeps the query log moving
	newest := qlog.Items[0].TS
	deadline := time.Now().Add(20 * time.Second)
	for {
		r.json("/api/querylog?limit=1", &qlog)
		if len(qlog.Items) == 1 && qlog.Items[0].TS > newest {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no new queries")
		}
		time.Sleep(200 * time.Millisecond)
	}

	r.stop()
	if netguard.Closed() {
		t.Error("gate still closed after the demo")
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("demo directory left: %v", entries)
	}
	if after := dirState(t, cfg.DataDir); after != before {
		t.Errorf("data dir changed: %q → %q", before, after)
	}

	// a restart starts fresh
	r = startDemo(t, cfg)
	if r.login(demo.User, demo.Password) != http.StatusSeeOther {
		t.Fatal("login after restart")
	}
	var rules struct {
		Text string `json:"text"`
	}
	r.json("/api/rules", &rules)
	if strings.Contains(rules.Text, "demo-change") || !strings.Contains(rules.Text, "muster") {
		t.Errorf("rules after restart: %q", rules.Text)
	}
	var clients struct {
		Clients []store.Client `json:"clients"`
	}
	r.json("/api/clients", &clients)
	if len(clients.Clients) != 3 {
		t.Errorf("clients after restart: %d", len(clients.Clients))
	}
	r.stop()
	if after := dirState(t, cfg.DataDir); after != before {
		t.Errorf("data dir changed: %q → %q", before, after)
	}
}

// The automatic list update runs in the demo too: it downloads nothing (the gate is watched)
// and only moves the sample numbers. Visitors cannot start one, so the list manager is asked
// directly.
func TestDemoListUpdate(t *testing.T) {
	watchGate(t)
	netguard.Close()
	defer netguard.Open()
	a, err := newApp(Config{DataDir: t.TempDir(), Demo: true, NoGeoDownload: true})
	if err != nil {
		t.Fatal(err)
	}
	defer a.st.Close()
	before, err := a.st.Lists()
	if err != nil || len(before) == 0 {
		t.Fatalf("lists %v %v", before, err)
	}
	a.lists.Refresh(before[0].ID)
	deadline := time.Now().Add(20 * time.Second)
	for {
		now, err := a.st.Lists()
		if err != nil {
			t.Fatal(err)
		}
		if now[0].UpdatedAt > before[0].UpdatedAt && !a.lists.Updating(before[0].ID) {
			if now[0].LastError != "" || now[0].RuleCount == before[0].RuleCount {
				t.Errorf("after the update: %+v", now[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("list not updated: %+v", now[0])
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Under Core, PK95_DEMO changes nothing: no demo, one log line.
func TestDemoIgnoredInCoreMode(t *testing.T) {
	cfg := testConfig(t, true)
	cfg.Demo = true
	cfg.DNSListen = freePort(t)
	// a store without lists: nothing to download in the test
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "pk95dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSettings(config.Defaults()); err != nil {
		t.Fatal(err)
	}
	st.Close()

	var logs bytes.Buffer
	var mu sync.Mutex
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, nil)))
	defer slog.SetDefault(old)

	r := startDemo(t, cfg)
	if netguard.Closed() {
		t.Error("gate closed in Core mode")
	}
	if portFree(cfg.DNSListen) {
		t.Error("no DNS listener in Core mode")
	}
	req, _ := http.NewRequest("GET", r.base+"/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.CoreToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		DNS struct {
			Listen string `json:"listen"`
		} `json:"dns"`
		CoreMode bool `json:"core_mode"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&status)
	resp.Body.Close()
	if resp.StatusCode != 200 || !status.CoreMode || status.DNS.Listen != cfg.DNSListen {
		t.Errorf("status %d %+v", resp.StatusCode, status)
	}
	if code, _ := r.do("GET", "/login", nil); code != 404 {
		t.Errorf("login page in Core mode: %d", code)
	}
	r.stop()

	st, err = store.Open(filepath.Join(cfg.DataDir, "pk95dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if n, _ := st.UserCount(); n != 0 {
		t.Errorf("users = %d", n)
	}
	if ls, _ := st.Lists(); len(ls) != 0 {
		t.Errorf("lists = %d", len(ls))
	}
	mu.Lock()
	defer mu.Unlock()
	if n := strings.Count(logs.String(), "PK95_DEMO wird ignoriert"); n != 1 {
		t.Errorf("log lines about PK95_DEMO: %d\n%s", n, logs.String())
	}
	if strings.Contains(logs.String(), "mode=demo") || !strings.Contains(logs.String(), "mode=core") {
		t.Errorf("start log: %s", logs.String())
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
