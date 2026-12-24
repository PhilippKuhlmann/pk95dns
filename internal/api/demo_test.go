package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"pk95dns/internal/cache"
	"pk95dns/internal/dnsserver"
)

func demoMode() envOpt { return func(d *Deps) { d.Demo = true } }

const demoError = `{"error":"In der Demo nicht möglich."}`

func expectDemoLocked(t *testing.T, what string, w interface {
	Result() *http.Response
}, body string) {
	t.Helper()
	if code := w.Result().StatusCode; code != http.StatusForbidden || strings.TrimSpace(body) != demoError {
		t.Errorf("%s: %d %s, want 403 %s", what, code, body, demoError)
	}
}

// storeDump is the content of every table except the login sessions, which signing in and
// out changes.
func storeDump(t *testing.T, e *env) string {
	t.Helper()
	names, err := e.st.DB.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT IN ('sessions', 'sqlite_stat1') ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for names.Next() {
		var n string
		if err := names.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	if err := names.Close(); err != nil || len(tables) < 8 {
		t.Fatalf("tables %v %v", tables, err)
	}
	var b strings.Builder
	for _, n := range tables {
		rows, err := e.st.DB.Query(`SELECT * FROM "` + n + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %v\n", n, cols)
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%v\n", vals)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

// demoWithData is a signed-in demo with one entry of every kind (id 1). The data are created
// through the API before the demo lock is on, so the bodies below are known to be valid.
func demoWithData(t *testing.T, ui string) *env {
	t.Helper()
	e := newEnv(t, uiURL(ui))
	e.login()
	for path, body := range map[string]any{
		"/api/lists":   map[string]any{"name": "Liste", "url": e.listServer.URL + "/list.txt", "kind": "block", "enabled": true},
		"/api/clients": demoBodies["POST /api/clients"],
		"/api/zones":   map[string]any{"name": "muster.example", "ttl": 300, "enabled": true},
		"/api/records": map[string]any{"name": "nas.example.com", "type": "A", "value": "192.0.2.20", "ttl": 300, "enabled": true},
	} {
		if w := e.do("POST", path, body); w.Code != 200 && w.Code != 201 && w.Code != 202 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	waitLists(e.lists)
	e.deps.Demo = true
	e.api = New(e.deps)
	return e
}

// demoBodies are valid bodies for some writing routes: without the lock they would change the
// data. The other routes get {}.
var demoBodies = map[string]any{
	"POST /api/password":    map[string]string{"current": "start-password-123", "new": "another-password-456"},
	"POST /api/protection":  map[string]any{"enabled": false, "minutes": 10},
	"PUT /api/rules":        map[string]string{"text": "||changed.example.com^"},
	"POST /api/rules/quick": map[string]string{"domain": "changed.example.com", "action": "block"},
	"POST /api/clients":     map[string]any{"name": "Laptop", "ids": []string{"192.0.2.10"}, "use_global_settings": true, "use_global_services": true},
	"PUT /api/services":     map[string]any{"blocked": []string{"tiktok"}},
	"POST /account/confirm": map[string]string{"password": "start-password-123"},
}

// The demo is read-only: every registered route that is not a plain read and not listed in
// demoWrites answers 403 with the demo error, and the stored data stay as they were.
func TestDemoReadOnly(t *testing.T) {
	for _, ui := range []string{"", testUIURL} {
		e := demoWithData(t, ui)
		before, reloads := storeDump(t, e), e.reloads
		locked := 0
		for _, pattern := range e.api.patterns {
			method, path, ok := strings.Cut(pattern, " ")
			methods := []string{method}
			if !ok { // no method in the pattern: it answers every method
				path, methods = pattern, []string{"POST", "PUT", "PATCH", "DELETE"}
			}
			path = strings.ReplaceAll(path, "{id}", "1")
			if strings.Contains(path, "{") {
				t.Fatalf("%s: unknown placeholder, extend the test", pattern)
			}
			for _, m := range methods {
				if safeMethod(m) || demoWrites[pattern] {
					continue
				}
				body, ok := demoBodies[pattern]
				if !ok {
					body = map[string]any{}
				}
				w := e.do(m, path, body)
				expectDemoLocked(t, m+" "+path, w, w.Body.String())
				locked++
			}
		}
		if locked < 30 {
			t.Errorf("only %d locked routes checked", locked)
		}
		waitLists(e.lists)
		if after := storeDump(t, e); after != before {
			t.Errorf("data changed:\n%s\n→\n%s", before, after)
		}
		if e.reloads != reloads {
			t.Errorf("%d reloads", e.reloads-reloads)
		}

		// a route added later is locked without anybody thinking of it
		e.api.mux.HandleFunc("POST /api/added-later", func(http.ResponseWriter, *http.Request) { t.Error("new route reached") })
		w := e.do("POST", "/api/added-later", map[string]any{})
		expectDemoLocked(t, "new route", w, w.Body.String())
	}

	// outside the demo the same requests do change the data
	e := newEnv(t)
	e.login()
	before := storeDump(t, e)
	expect(t, e.do("PUT", "/api/rules", demoBodies["PUT /api/rules"]), 200)
	if storeDump(t, e) == before {
		t.Error("storeDump does not see a change")
	}
}

// The routes of demoWrites work in the demo and change no data.
func TestDemoAllowedWrites(t *testing.T) {
	e := demoWithData(t, "")
	e.deps.TestUpstream = func(context.Context, string, []string, time.Duration) (time.Duration, error) {
		return 12 * time.Millisecond, nil
	}
	e.api = New(e.deps)
	for p := range demoWrites {
		if !slices.Contains(e.api.patterns, p) {
			t.Errorf("demoWrites: %s is no route", p)
		}
	}
	before := storeDump(t, e)
	checked := map[string]bool{}

	w := e.do("POST", "/api/upstreams/test", map[string]any{"upstreams": []string{"https://dns.example.com/dns-query"}})
	expect(t, w, 200)
	checked["POST /api/upstreams/test"] = true

	expect(t, e.do("POST", "/api/logout", map[string]any{}), http.StatusNoContent)
	checked["POST /api/logout"] = true
	expect(t, e.do("GET", "/api/me", nil), 401)
	w = e.do("POST", "/api/login", map[string]string{"username": "admin", "password": "start-password-123"}, noCookie())
	expect(t, w, 200)
	checked["POST /api/login"] = true

	e.cookie = nil
	c, tok := e.loginPage()
	w = e.form("/login", url.Values{"username": {"admin"}, "password": {"start-password-123"}, "csrf_token": {tok}}, withCookie(c))
	expect(t, w, http.StatusSeeOther)
	checked["POST /login"] = true
	e.cookie = cookieOf(w, sessionCookie)
	expect(t, e.do("GET", "/api/me", nil), 200)
	w = e.form("/logout", url.Values{"csrf_token": {deriveToken(e.cookie.Value, "csrf")}})
	expect(t, w, http.StatusSeeOther)
	checked["POST /logout"] = true
	expect(t, e.do("GET", "/api/me", nil), 401)

	for p := range demoWrites {
		if !checked[p] {
			t.Errorf("%s is allowed in the demo but not checked here", p)
		}
	}
	if after := storeDump(t, e); after != before {
		t.Errorf("data changed:\n%s\n→\n%s", before, after)
	}
}

// The password and passkey paths, with and without PK95_UI_URL: locked with the demo error,
// also the reading ones that only prepare a passkey; the passkey list answers empty.
func TestDemoLockedRoutes(t *testing.T) {
	for _, ui := range []string{"", testUIURL} {
		e := newEnv(t, demoMode(), uiURL(ui))
		e.login()
		w := e.do("POST", "/api/password", map[string]string{"current": "start-password-123", "new": "another-password-456"})
		expectDemoLocked(t, "password "+ui, w, w.Body.String())
		for _, r := range []struct{ method, path string }{
			{"GET", "/account/passkeys/options"},
			{"POST", "/account/passkeys"},
			{"DELETE", "/account/passkeys/1"},
			{"POST", "/account/confirm"},
		} {
			var body any
			if r.method == "POST" {
				body = map[string]string{"password": "start-password-123"}
			}
			w := e.do(r.method, r.path, body)
			expectDemoLocked(t, r.method+" "+r.path+" "+ui, w, w.Body.String())
		}
		w = e.do("GET", "/account/passkeys", nil)
		expect(t, w, 200)
		if strings.TrimSpace(w.Body.String()) != "[]" {
			t.Errorf("passkey list %s", w.Body)
		}
		c, tok := e.loginPage(noCookie())
		for _, r := range []struct{ method, path string }{{"GET", "/login/passkey/options"}, {"POST", "/login/passkey"}} {
			var body any
			if r.method == "POST" {
				body = map[string]any{"credential": map[string]any{}, "remember": false}
			}
			w := e.do(r.method, r.path, body, noCookie(), withCookie(c), header(csrfHeader, tok))
			expectDemoLocked(t, r.method+" "+r.path+" "+ui, w, w.Body.String())
		}
		// the password still works, and the login lockout stays on
		if u, err := e.st.UserByName("admin"); err != nil || u.ID == 0 {
			t.Fatal(err)
		}
		for i := 0; i < 5; i++ {
			e.do("POST", "/api/login", map[string]string{"username": "admin", "password": "wrong"}, noCookie(), remote("192.0.2.7:1000"))
		}
		w = e.do("POST", "/api/login", map[string]string{"username": "admin", "password": "start-password-123"}, noCookie(), remote("192.0.2.7:1000"))
		expect(t, w, http.StatusTooManyRequests)
	}

	// outside the demo the same routes are not locked
	e := newEnv(t)
	e.login()
	w := e.do("POST", "/api/password", map[string]string{"current": "start-password-123", "new": "another-password-456"})
	if w.Code == http.StatusForbidden {
		t.Errorf("password locked outside the demo: %s", w.Body)
	}
	w = e.do("GET", "/account/passkeys", nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("passkeys without PK95_UI_URL outside the demo: %d %s", w.Code, w.Body)
	}
}

// The demo blocks of the UI kit (PK95:DEMO): the banner on every page and the login hint,
// only in demo mode.
func TestDemoBannerAndLoginHint(t *testing.T) {
	for _, demo := range []bool{false, true} {
		var opts []envOpt
		if demo {
			opts = append(opts, demoMode())
		}
		e := newEnv(t, opts...)
		w := e.do("GET", "/login", nil)
		expect(t, w, 200)
		body := w.Body.String()
		hint := strings.Contains(body, "data-demo-login") && strings.Contains(body, "<dd>pk95-demo-2026</dd>") &&
			strings.Contains(body, `value="pk95-demo-2026"`) && strings.Contains(body, "autofocus>Anmelden</button>")
		if hint != demo || strings.Contains(body, "data-demo") != demo {
			t.Errorf("demo %v: login hint %v", demo, hint)
		}
		if demo && (!strings.Contains(body, `name="username" value="demo"`) || strings.Contains(body, "initial-admin-password")) {
			t.Error("demo login page: user name or tagline")
		}
		if !demo && !strings.Contains(body, "initial-admin-password") {
			t.Error("login page: tagline")
		}
		e.login()
		paths := []string{"/account"}
		for p := range pagePaths {
			paths = append(paths, p)
		}
		for _, p := range paths {
			w := e.do("GET", p, nil)
			expect(t, w, 200)
			body := w.Body.String()
			banner := strings.Contains(body, "data-demo-banner") && strings.Contains(body, "Du kannst alles ansehen, Speichern und Ändern ist gesperrt.")
			if banner != demo || strings.Contains(body, "data-demo") != demo {
				t.Errorf("demo %v: %s banner %v", demo, p, banner)
			}
		}
		w = e.do("GET", "/account", nil)
		if !strings.Contains(w.Body.String(), `data-passkeys`) { // the page shows the 403's text itself (dns.js)
			t.Errorf("demo %v: account page", demo)
		}
	}
}

// The demo's stand-ins replace the listener status, the cache numbers and the upstream test.
func TestDemoStandIns(t *testing.T) {
	tested := 0
	e := newEnv(t, demoMode(), func(d *Deps) {
		d.DNSStatus = func() dnsserver.ListenStatus {
			return dnsserver.ListenStatus{Listen: "0.0.0.0:53", UDP: true, TCP: true}
		}
		d.CacheStats = func() cache.Stats { return cache.Stats{Entries: 6824, Hits: 10, Misses: 5} }
		d.TestUpstream = func(context.Context, string, []string, time.Duration) (time.Duration, error) {
			tested++
			return 12 * time.Millisecond, nil
		}
	})
	e.login()
	var st struct {
		DNS   dnsserver.ListenStatus `json:"dns"`
		Cache struct {
			Entries int `json:"entries"`
		} `json:"cache"`
	}
	w := e.do("GET", "/api/status", nil)
	expect(t, w, 200)
	decodeBody(t, w, &st)
	if st.DNS.Listen != "0.0.0.0:53" || !st.DNS.UDP || st.Cache.Entries != 6824 {
		t.Errorf("status %+v", st)
	}
	w = e.do("POST", "/api/upstreams/test", map[string]any{"upstreams": []string{"https://dns.example.com/dns-query"}})
	expect(t, w, 200)
	if tested != 1 || !strings.Contains(w.Body.String(), `"ms":12`) {
		t.Errorf("upstream test %d %s", tested, w.Body)
	}
}
