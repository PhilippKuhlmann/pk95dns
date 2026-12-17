package api

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"pk95dns/web"
)

// pagePaths are the pages of the interface in menu order.
var pagePaths = map[string]string{
	"/": "Übersicht", "/log": "Abfragen", "/lists": "Blocklisten", "/rules": "Eigene Regeln", "/records": "DNS-Einträge",
	"/services": "Dienste", "/countries": "Länder", "/clients": "Clients", "/settings": "Einstellungen",
}

// form posts url-encoded fields (as the browser does with the login and logout forms).
func (e *env) form(path string, fields url.Values, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	opts = append([]reqOpt{header("Content-Type", "application/x-www-form-urlencoded")}, opts...)
	return e.do("POST", path, fields.Encode(), opts...)
}

func cookieOf(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

var csrfMeta = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)">`)
var csrfInput = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

// loginPage opens GET /login and returns the login cookie and the token of the form.
func (e *env) loginPage(opts ...reqOpt) (*http.Cookie, string) {
	e.t.Helper()
	w := e.do("GET", "/login", nil, opts...)
	expect(e.t, w, 200)
	c := cookieOf(w, loginCookie)
	m := csrfInput.FindStringSubmatch(w.Body.String())
	if c == nil || m == nil {
		e.t.Fatalf("login page without cookie or token: %v", w.Header())
	}
	return c, m[1]
}

func withCookie(c *http.Cookie) reqOpt {
	return func(r *http.Request) { r.AddCookie(c) }
}

func TestUIPagesNeedSession(t *testing.T) {
	e := newEnv(t)
	for p := range pagePaths {
		w := e.do("GET", p, nil)
		expect(t, w, http.StatusSeeOther)
		if loc := w.Header().Get("Location"); loc != "/login" {
			t.Errorf("%s: Location %q", p, loc)
		}
	}
	for _, p := range []string{"/index.html", "/some/deep/route", "/app.js", "/style.css"} {
		w := e.do("GET", p, nil)
		expect(t, w, 404)
		if strings.Contains(w.Body.String(), "<html") {
			t.Errorf("%s: 404 renders a page", p)
		}
	}
	expect(t, e.do("POST", "/", "{}"), http.StatusMethodNotAllowed)
}

func TestUIPages(t *testing.T) {
	e := newEnv(t)
	e.login()
	token := deriveToken(e.cookie.Value, "csrf")
	for p, title := range pagePaths {
		w := e.do("GET", p, nil)
		expect(t, w, 200)
		h := w.Header()
		if !strings.HasPrefix(h.Get("Content-Type"), "text/html") || h.Get("Cache-Control") != "no-store" || h.Get("Content-Security-Policy") != uiCSP {
			t.Errorf("%s: headers %v", p, h)
		}
		body := w.Body.String()
		if m := csrfMeta.FindStringSubmatch(body); m == nil || m[1] != token {
			t.Errorf("%s: CSRF meta %v, want %q", p, m, token)
		}
		for _, want := range []string{
			"<title>" + title + " · PK95 DNS</title>",
			`<script src="/static/app.js" defer></script>`,
			`<script src="/ui/pk95.js" defer></script>`,
			`data-login-url="/login"`,
			`action="/logout"`,
			`aria-current="page"`,
			">AD</span>", // initials of "admin"
			"1.2.3",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: body lacks %q", p, want)
			}
		}
		// one sidebar entry per page, exactly one of them current
		if n := strings.Count(body, `aria-current="page"`); n != 1 {
			t.Errorf("%s: %d current entries", p, n)
		}
		for q := range pagePaths {
			if !strings.Contains(body, `href="`+q+`"`) {
				t.Errorf("%s: no menu entry for %s", p, q)
			}
		}
		// the app's own app.js must come before the kit (it registers on alpine:init)
		if strings.Index(body, "/static/app.js") > strings.Index(body, "/ui/pk95.js") {
			t.Errorf("%s: app.js after pk95.js", p)
		}
	}
	// the standalone extras: password change in the user menu and on the settings page
	w := e.do("GET", "/settings", nil)
	for _, want := range []string{`href="/settings#konto"`, `id="konto"`, `autocomplete="new-password"`, "Passwort ändern"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("settings: body lacks %q", want)
		}
	}
	// password fields stay empty (write-only)
	if regexp.MustCompile(`type="password"[^>]*value=`).MatchString(w.Body.String()) {
		t.Error("password field with a value")
	}
	// HEAD: headers only
	w = e.do("HEAD", "/", nil)
	expect(t, w, 200)
	if w.Body.Len() != 0 {
		t.Errorf("HEAD body %d bytes", w.Body.Len())
	}
}

func TestUIAssets(t *testing.T) {
	e := newEnv(t)
	tests := []struct{ path, ctype, contains string }{
		{"/ui/pk95.js", "text/javascript", "pk95"},
		{"/ui/pk95.css", "text/css", ""},
		{"/ui/theme.js", "text/javascript", "color-theme"},
		{"/ui/logos/dns.svg", "image/svg+xml", "<svg"},
		{"/static/app.js", "text/javascript", "alpine:init"},
	}
	for _, tc := range tests {
		w := e.do("GET", tc.path, nil) // no session needed
		expect(t, w, 200)
		if !strings.HasPrefix(w.Header().Get("Content-Type"), tc.ctype) {
			t.Errorf("%s: content type %q", tc.path, w.Header().Get("Content-Type"))
		}
		if w.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: cache control %q", tc.path, w.Header().Get("Cache-Control"))
		}
		if !strings.Contains(w.Body.String(), tc.contains) {
			t.Errorf("%s: body lacks %q", tc.path, tc.contains)
		}
	}
	for _, p := range []string{"/ui/", "/ui/missing.js", "/static/", "/ui/../templates/layout.html", "/static/%2e%2e/embed.go", "/ui/fonts"} {
		w := e.do("GET", p, nil)
		if loc := w.Header().Get("Location"); w.Code/100 == 3 && loc != "" {
			w = e.do("GET", loc, nil) // the mux cleans the path; the clean one is not served either
		}
		if w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	expect(t, e.do("POST", "/ui/pk95.js", "{}"), http.StatusMethodNotAllowed)
}

// The drawing next to the login card: both files are on the page and are served without a
// session. The theme shows one of them. Only this app's drawings are in the binary.
func TestLoginDrawing(t *testing.T) {
	e := newEnv(t)
	w := e.do("GET", "/login", nil)
	expect(t, w, 200)
	page := w.Body.String()
	for _, p := range []string{"/ui/plans/dns.svg", "/ui/plans/dns-dark.svg"} {
		if strings.Count(page, `<img src="`+p+`" alt=""`) != 1 {
			t.Errorf("login page lacks %s", p)
		}
		w := e.do("GET", p, nil)
		expect(t, w, 200)
		if ct := w.Header().Get("Content-Type"); ct != "image/svg+xml" {
			t.Errorf("%s: content type %q", p, ct)
		}
		if !strings.HasPrefix(w.Body.String(), "<svg") {
			t.Errorf("%s: no drawing", p)
		}
	}
	files, err := fs.ReadDir(web.FS, "ui/plans")
	if err != nil || len(files) != 2 {
		t.Errorf("ui/plans: %v %v", files, err)
	}
}

func TestLoginPage(t *testing.T) {
	e := newEnv(t)
	w := e.do("GET", "/login", nil)
	expect(t, w, 200)
	if w.Header().Get("Content-Security-Policy") != uiCSP || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", w.Header())
	}
	body := w.Body.String()
	for _, want := range []string{`<form method="POST" action="/login">`, `name="username" value="admin"`, `name="password"`,
		`name="csrf_token"`, "initial-admin-password", "<title>Anmeldung · PK95 DNS</title>"} {
		if !strings.Contains(body, want) {
			t.Errorf("login page lacks %q", want)
		}
	}
	c := cookieOf(w, loginCookie)
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Secure || c.Path != "/login" || len(c.Value) < 32 {
		t.Fatalf("login cookie = %+v", c)
	}
	if m := csrfInput.FindStringSubmatch(body); m == nil || m[1] != deriveToken(c.Value, "login") || strings.Contains(body, c.Value) {
		t.Error("form token is not derived from the login cookie, or the cookie value is in the page")
	}
	// the cookie is kept: a second visit shows the same token
	w = e.do("GET", "/login", nil, withCookie(c))
	if cookieOf(w, loginCookie) != nil || !strings.Contains(w.Body.String(), deriveToken(c.Value, "login")) {
		t.Error("login cookie replaced on the second visit")
	}
	// behind an https proxy the cookie is Secure
	w = e.do("GET", "/login", nil, header("X-Forwarded-Proto", "https"))
	if c := cookieOf(w, loginCookie); c == nil || !c.Secure {
		t.Errorf("login cookie behind https = %+v", c)
	}
	// signed in: on to the overview
	e.login()
	w = e.do("GET", "/login", nil)
	expect(t, w, http.StatusSeeOther)
	if w.Header().Get("Location") != "/" {
		t.Errorf("Location %q", w.Header().Get("Location"))
	}
}

func TestLoginForm(t *testing.T) {
	e := newEnv(t)
	e.createUser("admin", "start-password-123")
	c, tok := e.loginPage()
	ip := remote("192.0.2.30:4000")

	// without or with a wrong CSRF token: no login, not even a password check
	for name, fields := range map[string]url.Values{
		"no token":    {"username": {"admin"}, "password": {"start-password-123"}},
		"wrong token": {"username": {"admin"}, "password": {"start-password-123"}, "csrf_token": {"x" + tok}},
	} {
		w := e.form("/login", fields, withCookie(c), ip)
		expect(t, w, http.StatusForbidden)
		if !strings.Contains(w.Body.String(), msgLoginStale) || cookieOf(w, sessionCookie) != nil {
			t.Errorf("%s: %s", name, w.Body)
		}
	}
	// the token without its cookie does not work either
	w := e.form("/login", url.Values{"username": {"admin"}, "password": {"start-password-123"}, "csrf_token": {tok}}, ip)
	expect(t, w, http.StatusForbidden)

	// wrong password: the page again with the error and the name entered
	w = e.form("/login", url.Values{"username": {"admin"}, "password": {"wrong"}, "csrf_token": {tok}}, withCookie(c), ip)
	expect(t, w, http.StatusUnauthorized)
	if !strings.Contains(w.Body.String(), "Benutzername oder Passwort ist falsch.") || cookieOf(w, sessionCookie) != nil {
		t.Errorf("wrong password: %s", w.Body)
	}

	// success: session cookie, login cookie removed, on to the overview
	w = e.form("/login", url.Values{"username": {"admin"}, "password": {"start-password-123"}, "csrf_token": {tok}},
		withCookie(c), ip, header("X-Forwarded-Proto", "https"))
	expect(t, w, http.StatusSeeOther)
	if w.Header().Get("Location") != "/" {
		t.Errorf("Location %q", w.Header().Get("Location"))
	}
	s := sessionCookieOf(t, w)
	if !s.HttpOnly || s.SameSite != http.SameSiteStrictMode || !s.Secure || s.Path != "/" || len(s.Value) < 40 {
		t.Errorf("session cookie = %+v", s)
	}
	if lc := cookieOf(w, loginCookie); lc == nil || lc.MaxAge >= 0 {
		t.Errorf("login cookie not removed: %+v", lc)
	}
	e.cookie = s
	expect(t, e.do("GET", "/", nil), 200)
	expect(t, e.do("GET", "/api/me", nil), 200)
}

func TestLoginFormLockout(t *testing.T) {
	e := newEnv(t)
	e.createUser("admin", "start-password-123")
	c, tok := e.loginPage()
	ip := remote("192.0.2.31:4000")
	for i := 0; i < loginFailures; i++ {
		w := e.form("/login", url.Values{"username": {"admin"}, "password": {"wrong"}, "csrf_token": {tok}}, withCookie(c), ip)
		expect(t, w, http.StatusUnauthorized)
	}
	// blocked, even with the right password; the JSON login shares the counter
	w := e.form("/login", url.Values{"username": {"admin"}, "password": {"start-password-123"}, "csrf_token": {tok}}, withCookie(c), ip)
	expect(t, w, http.StatusTooManyRequests)
	if !strings.Contains(w.Body.String(), "15 Minuten") || cookieOf(w, sessionCookie) != nil {
		t.Errorf("lockout page: %s", w.Body)
	}
	expect(t, e.do("POST", "/api/login", map[string]string{"username": "admin", "password": "start-password-123"}, ip), http.StatusTooManyRequests)
	// another client is not affected
	w = e.form("/login", url.Values{"username": {"admin"}, "password": {"start-password-123"}, "csrf_token": {tok}},
		withCookie(c), remote("198.51.100.4:1"))
	expect(t, w, http.StatusSeeOther)
	// after the window it works again
	e.now = e.now.Add(loginWindow + time.Second)
	w = e.form("/login", url.Values{"username": {"admin"}, "password": {"start-password-123"}, "csrf_token": {tok}}, withCookie(c), ip)
	expect(t, w, http.StatusSeeOther)
}

func TestCSRF(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := map[string]any{"enabled": true}

	// state-changing API requests with the session need the token of that session
	w := e.do("POST", "/api/protection", body, noCSRF())
	expect(t, w, http.StatusForbidden)
	if errorOf(t, w) != msgCSRF {
		t.Errorf("message %q", errorOf(t, w))
	}
	expect(t, e.do("POST", "/api/protection", body, header(csrfHeader, "x"+deriveToken(e.cookie.Value, "csrf"))), http.StatusForbidden)
	expect(t, e.do("POST", "/api/protection", body, header(csrfHeader, deriveToken(e.cookie.Value, "login"))), http.StatusForbidden)
	for _, m := range []string{"PUT", "DELETE"} {
		expect(t, e.do(m, "/api/stats", nil, noCSRF()), http.StatusForbidden)
	}
	// the token of another session does not fit
	first := e.cookie
	e.cookie = nil
	w = e.do("POST", "/api/login", map[string]string{"username": "admin", "password": "start-password-123"})
	expect(t, w, 200)
	second := sessionCookieOf(t, w)
	e.cookie = first
	expect(t, e.do("POST", "/api/protection", body, header(csrfHeader, deriveToken(second.Value, "csrf"))), http.StatusForbidden)

	// a form field only counts for form posts, not inside a JSON body
	expect(t, e.do("POST", "/api/protection", `{"enabled":true,"csrf_token":"`+deriveToken(first.Value, "csrf")+`"}`, noCSRF()), http.StatusForbidden)

	// accepted: the right header; reading needs none
	expect(t, e.do("POST", "/api/protection", body), 200)
	expect(t, e.do("GET", "/api/status", nil, noCSRF()), 200)
	expect(t, e.do("DELETE", "/api/stats", nil), 204)

	// logout over the API needs it as well
	expect(t, e.do("POST", "/api/logout", nil, noCSRF()), http.StatusForbidden)
	expect(t, e.do("GET", "/api/me", nil), 200)
	expect(t, e.do("POST", "/api/logout", nil), 204)
	expect(t, e.do("GET", "/api/me", nil), 401)
}

func TestLogoutForm(t *testing.T) {
	e := newEnv(t)
	e.login()
	tok := deriveToken(e.cookie.Value, "csrf")

	// without the token: refused, the session stays
	w := e.form("/logout", url.Values{}, noCSRF())
	expect(t, w, http.StatusForbidden)
	expect(t, e.do("GET", "/api/me", nil), 200)

	// with the form field (as the user menu sends it)
	w = e.form("/logout", url.Values{"csrf_token": {tok}}, noCSRF())
	expect(t, w, http.StatusSeeOther)
	if w.Header().Get("Location") != "/login" {
		t.Errorf("Location %q", w.Header().Get("Location"))
	}
	if c := sessionCookieOf(t, w); c.MaxAge >= 0 || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cleared cookie = %+v", c)
	}
	expect(t, e.do("GET", "/api/me", nil), 401)
	expect(t, e.do("GET", "/", nil), http.StatusSeeOther)

	// without a session it just goes to the login page
	e.cookie = nil
	expect(t, e.form("/logout", url.Values{}), http.StatusSeeOther)
}

// Under Core nothing changes: no interface, no login, /api/* with the token only.
func TestCoreModeUnchanged(t *testing.T) {
	e := newEnv(t, coreMode(testToken))
	for _, p := range []string{"/login", "/ui/pk95.js", "/ui/pk95.css", "/static/app.js", "/log", "/settings", "/index.html"} {
		if w := e.do("GET", p, nil); w.Code != 404 {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
	w := e.do("GET", "/", nil)
	expect(t, w, 200)
	if !strings.Contains(w.Body.String(), "PK95 Core verwaltet") || strings.Contains(w.Body.String(), "pk95.js") {
		t.Errorf("root note: %s", w.Body)
	}
	if strings.Contains(w.Header().Get("Content-Security-Policy"), "unsafe-eval") {
		t.Error("Core note with the CSP of the interface")
	}
	for _, p := range []string{"/login", "/logout"} {
		w := e.form(p, url.Values{"username": {"admin"}, "password": {"x"}})
		if w.Code < 400 || cookieOf(w, sessionCookie) != nil || cookieOf(w, loginCookie) != nil {
			t.Errorf("POST %s in Core mode: %d %v", p, w.Code, w.Header())
		}
	}
	// the API: token only, no CSRF token needed, no session
	expect(t, e.do("GET", "/api/status", nil), 401)
	expect(t, e.do("POST", "/api/protection", map[string]any{"enabled": true}, bearer(testToken)), 200)
	expect(t, e.do("POST", "/api/protection", map[string]any{"enabled": true}), 401)
	w = e.do("GET", "/api/status", nil, bearer(testToken))
	expect(t, w, 200)
	if w.Header().Get("Content-Security-Policy") != csp {
		t.Errorf("API CSP %q", w.Header().Get("Content-Security-Policy"))
	}
}

func TestUITemplatesHelpers(t *testing.T) {
	for in, want := range map[string]string{"admin": "AD", "a": "A", "": "", "jo-anne": "JO", "Ölaf": "ÖL", "x1": "X1"} {
		if got := initials(in); got != want {
			t.Errorf("initials(%q) = %q, want %q", in, got, want)
		}
	}
	if tokenEqual("", "") || !tokenEqual("abc", "abc") || tokenEqual("abc", "abd") {
		t.Error("tokenEqual")
	}
	if deriveToken("s", "csrf") == deriveToken("s", "login") || deriveToken("s", "csrf") == deriveToken("t", "csrf") {
		t.Error("tokens of different purposes or secrets are equal")
	}
	if _, err := classFunc("no-such-set"); err == nil {
		t.Error("unknown class set accepted")
	}
}
