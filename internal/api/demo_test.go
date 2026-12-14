package api

import (
	"context"
	"net/http"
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

// In the demo the password, the passkeys and the passkey login are locked with the demo
// error; everything else works as usual. Passkeys: the list answers (empty), with and
// without PK95_UI_URL.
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
		hint := strings.Contains(body, "data-demo-login") && strings.Contains(body, "Benutzer <strong>demo</strong>, Passwort <strong>pk95-demo-2026</strong>")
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
			banner := strings.Contains(body, "data-demo-banner") && strings.Contains(body, "Alle Daten sind Beispieldaten")
			if banner != demo || strings.Contains(body, "data-demo") != demo {
				t.Errorf("demo %v: %s banner %v", demo, p, banner)
			}
		}
		w = e.do("GET", "/account", nil)
		if strings.Contains(w.Body.String(), "data-passkeys-demo") != demo || strings.Contains(w.Body.String(), `x-data="pk95Passkeys"`) == demo {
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
