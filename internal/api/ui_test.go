package api

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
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
			`<script src="/ui/pk95-ui.js?v=1.2.3" defer></script>`,
			`<script src="/static/dns.js?v=1.2.3" defer></script>`,
			`<link rel="stylesheet" href="/ui/components.css?v=1.2.3">`,
			`<body class="pk">`,
			`action="/logout"`,
			`href="/settings#konto"`,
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
		// dns.js builds on pk95-ui.js
		if strings.Index(body, "/static/dns.js") < strings.Index(body, "/ui/pk95-ui.js") {
			t.Errorf("%s: dns.js before pk95-ui.js", p)
		}
	}
	// the standalone extras: password change in the user menu and on the settings page
	w := e.do("GET", "/settings", nil)
	for _, want := range []string{`id="konto"`, `autocomplete="new-password"`, "Passwort ändern"} {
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
		{"/ui/pk95-ui.js", "text/javascript", "pk95ui"},
		{"/ui/components.css", "text/css", ".pk-"},
		{"/ui/theme.js", "text/javascript", "localStorage"},
		{"/ui/logos/dns.svg", "image/svg+xml", "<svg"},
		{"/ui/fonts/SpaceGrotesk-Regular.woff2", "font/woff2", ""},
		{"/static/dns.js", "text/javascript", "window.dns"},
		{"/static/dns.css", "text/css", ".dns-"},
	}
	for _, tc := range tests {
		w := e.do("GET", tc.path, nil) // no session needed
		expect(t, w, 200)
		if !strings.HasPrefix(w.Header().Get("Content-Type"), tc.ctype) {
			t.Errorf("%s: content type %q", tc.path, w.Header().Get("Content-Type"))
		}
		if w.Header().Get("Cache-Control") != "no-cache" || w.Header().Get("ETag") == "" {
			t.Errorf("%s: cache control %q, ETag %q", tc.path, w.Header().Get("Cache-Control"), w.Header().Get("ETag"))
		}
		// with the version the pages link it is kept, with another version it revalidates
		if w := e.do("GET", tc.path+"?v=1.2.3", nil); w.Header().Get("Cache-Control") != "public, max-age=604800, immutable" {
			t.Errorf("%s?v=1.2.3: cache control %q", tc.path, w.Header().Get("Cache-Control"))
		}
		if w := e.do("GET", tc.path+"?v=1.0.0", nil); w.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%s?v=1.0.0: cache control %q", tc.path, w.Header().Get("Cache-Control"))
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
	expect(t, e.do("POST", "/ui/pk95-ui.js", "{}"), http.StatusMethodNotAllowed)
}

// The drawing next to the login card: both files are on the page and are served without a
// session. The theme shows one of them. Only this app's drawings are in the binary.
func TestLoginDrawing(t *testing.T) {
	e := newEnv(t)
	w := e.do("GET", "/login", nil)
	expect(t, w, 200)
	page := w.Body.String()
	for _, p := range []string{"/ui/plans/dns.svg", "/ui/plans/dns-dark.svg"} {
		if strings.Count(page, `src="`+p+`?v=1.2.3" alt=""`) != 1 {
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

	// without the token: refused with the page "Formular abgelaufen", the session stays
	w := e.form("/logout", url.Values{}, noCSRF())
	expect(t, w, 419)
	if !strings.Contains(w.Body.String(), `data-error-page="419"`) {
		t.Errorf("logout without token: %s", w.Body)
	}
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
	for in, want := range map[any]string{0: "0", 999: "999", 1234: "1.234", int64(1234567): "1.234.567", -5000: "−5.000", 12.9: "12"} {
		if got := formatInt(in); got != want {
			t.Errorf("formatInt(%v) = %q, want %q", in, got, want)
		}
	}
}

// The error pages of the web interface, in PK95 Design and German; /api and /core keep JSON.
func TestErrorPages(t *testing.T) {
	e := newEnv(t)
	page := func(w *httptest.ResponseRecorder, code int, title string) {
		t.Helper()
		expect(t, w, code)
		body := w.Body.String()
		for _, want := range []string{`data-error-page="` + strconv.Itoa(code) + `"`, "<h1>" + title + "</h1>", `<body class="pk">`,
			`<link rel="stylesheet" href="/ui/components.css?v=1.2.3">`} {
			if !strings.Contains(body, want) {
				t.Errorf("%d: page lacks %q", code, want)
			}
		}
		if w.Header().Get("Content-Security-Policy") != uiCSP || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Errorf("%d: headers %v", code, w.Header())
		}
	}
	html := header("Accept", "text/html")

	// 404: a browser opening an address that does not exist; a script gets plain text
	page(e.do("GET", "/gibt-es-nicht", nil, html), 404, "Diese Seite gibt es nicht")
	if w := e.do("GET", "/gibt-es-nicht", nil); w.Code != 404 || strings.Contains(w.Body.String(), "<html") {
		t.Errorf("404 without Accept text/html: %d %s", w.Code, w.Body)
	}

	// 419: logout with a stale form
	e.login()
	if w := e.do("GET", "/api/gibt-es-nicht", nil, html); w.Code != 404 || errorOf(t, w) != "Nicht gefunden." {
		t.Errorf("/api 404: %d %s", w.Code, w.Body)
	}
	page(e.form("/logout", url.Values{"csrf_token": {"stale"}}, noCSRF()), 419, "Formular abgelaufen")

	// 429: too many failed logins
	c, tok := e.loginPage(noCookie())
	ip := remote("192.0.2.44:1")
	for i := 0; i < loginFailures; i++ {
		e.form("/login", url.Values{"username": {"admin"}, "password": {"wrong"}, "csrf_token": {tok}}, noCookie(), noCSRF(), withCookie(c), ip)
	}
	w := e.form("/login", url.Values{"username": {"admin"}, "password": {"wrong"}, "csrf_token": {tok}}, noCookie(), noCSRF(), withCookie(c), ip)
	page(w, 429, "Zu viele Versuche")
	if !strings.Contains(w.Body.String(), "15 Minuten") || !strings.Contains(w.Body.String(), `href="/login"`) {
		t.Errorf("429: %s", w.Body)
	}

	// 403 and 500: the same sheet (403 has no route of its own today; 500 when a page fails)
	for code, title := range map[int]string{403: "Kein Zugriff", 500: "Da ist etwas schiefgelaufen"} {
		rec := httptest.NewRecorder()
		e.api.errorPage(rec, httptest.NewRequest("GET", "/", nil), code)
		page(rec, code, title)
	}
}

// Nothing of the old UI kit comes back: no files, no Tailwind or Alpine markup, colours only
// through var(--pk-…) of the design package.
func TestNoOldKit(t *testing.T) {
	for _, gone := range []string{"ui/pk95.css", "ui/pk95.js", "ui/icons.json", "static/app.js"} {
		if _, err := fs.Stat(web.FS, gone); err == nil {
			t.Errorf("%s is back", gone)
		}
	}
	// the design package is a copy: only this app's logo and drawing
	for _, dir := range []string{"ui/logos", "ui/plans"} {
		entries, _ := fs.ReadDir(web.FS, dir)
		for _, f := range entries {
			if !strings.HasPrefix(f.Name(), "dns") {
				t.Errorf("%s/%s: logo or drawing of another app", dir, f.Name())
			}
		}
	}
	old := regexp.MustCompile(`x-data|x-show|x-on:|x-bind|x-model|x-text|x-for|@click|:class=|\b(dark|hover|sm|md|lg|xl):[a-z]|\bclass="(?:[^"]*\s)?(flex|grid|text-(xs|sm|gray-\d+)|bg-[a-z]+-\d+|px-\d|py-\d|rounded-(lg|xl)|font-DINPro)[\s"]|\{\{cls |pk95\.notice|\$store`)
	hex := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`)
	err := fs.WalkDir(web.FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(p, "ui/") {
			return err
		}
		if !strings.HasSuffix(p, ".html") && !strings.HasSuffix(p, ".js") && !strings.HasSuffix(p, ".css") {
			return nil
		}
		b, _ := fs.ReadFile(web.FS, p)
		text := string(b)
		if m := old.FindString(text); m != "" {
			t.Errorf("%s: old kit markup %q", p, m)
		}
		// hex colours: not in CSS, templates or scripts (a URL fragment like #konto is no colour)
		for _, m := range hex.FindAllStringIndex(text, -1) {
			before := text[max(0, m[0]-12):m[0]]
			if strings.Contains(before, "href=") || strings.Contains(before, "'#") || strings.HasSuffix(before, "/") || strings.Contains(before, "icons.svg") {
				continue
			}
			if strings.HasSuffix(p, ".css") || regexp.MustCompile(`(color|fill|stroke|background)\s*[:=]\s*["']?$`).MatchString(before) {
				t.Errorf("%s: hex colour %q", p, text[m[0]:m[1]])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
