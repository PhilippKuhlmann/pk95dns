package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"pk95dns/web"
)

// The standalone web interface in PK95 Design (the package of ~/code/pk95design, copied
// unchanged to web/ui; docs/api.md → Web interface): the pages render on the server from the
// app's own API (called in-process with the session, apiGet); their actions call the API from
// the browser with the session cookie and the CSRF token (static/dns.js). In Core mode none of
// these routes exist; "/" stays the Core note.

// uiCSP is the Content-Security-Policy of the HTML pages of the interface: own scripts only,
// no inline scripts, no eval. Inline styles stay allowed (widths of bars, the charts of
// pk95-ui.js). JSON answers keep csp.
const uiCSP = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; " +
	"script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

const (
	// loginCookie carries a random value that binds the CSRF token of the login form.
	loginCookie = "pk95dns_login"
	csrfHeader  = "X-CSRF-Token"
	csrfField   = "csrf_token"

	msgCSRF       = "Ungültiges oder fehlendes CSRF-Token. Bitte lade die Seite neu."
	msgLoginStale = "Die Anmeldeseite war nicht mehr gültig. Bitte melde dich erneut an."
	loginTagline  = "Benutzer admin. Beim ersten Start steht das Passwort in der Datei initial-admin-password im Datenordner."
	demoTagline   = "Eine Demo mit den Beispieldaten der Muster GmbH, nur zum Ansehen."
	demoUser      = "demo" // the login of the demo (internal/demo.User)
	appID         = "dns"
	appName       = "DNS"
)

// deriveToken derives a public token from a secret cookie value: the CSRF token of a
// session (purpose "csrf") or of the login form (purpose "login"). The cookie itself is
// HttpOnly; the token goes into the page.
func deriveToken(secret, purpose string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("pk95dns " + purpose))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func tokenEqual(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// safeMethod: requests that change nothing and need no CSRF token.
func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// submittedCSRF returns the CSRF token of a request: header X-CSRF-Token, or the form field
// csrf_token of a form post (the body of other content types is not touched).
func submittedCSRF(r *http.Request) string {
	if v := r.Header.Get(csrfHeader); v != "" {
		return v
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil && mt == "application/x-www-form-urlencoded" {
		return r.PostFormValue(csrfField)
	}
	return ""
}

// validCSRF checks the CSRF token of a request made with session s (constant time).
func validCSRF(r *http.Request, s session) bool {
	return tokenEqual(submittedCSRF(r), deriveToken(s.token, "csrf"))
}

// --- Templates ----------------------------------------------------------------

type navItem struct{ Key, Path, Label, Icon string }

// view is what the layout needs; Data is the page's own (pageLoaders).
type view struct {
	Key, Title, Version, User, Initials, CSRF string
	Nav                                       []navItem
	Data                                      any
	Demo                                      bool
	Script                                    bool // static/pages/<key>.js exists
}

type loginData struct {
	Version, CSRF, Username, Error, Tagline string
	Remember                                bool
	Demo                                    bool // the demo login (PK95:DEMO in login.html)
}

// errorView: an error page of PK95 Design (site/seiten/fehler*.html).
type errorView struct {
	Version, Title, Text, Href, Button string
	Code                               int
}

// pageLoader builds the data of one page from the API (apiGet, with the request's session).
type pageLoader func(a *API, r *http.Request) any

// pageLoaders and pageFuncs are filled by the page files (page_<key>.go) in init: the data of
// each page and the template functions only it needs.
var (
	pageLoaders = map[string]pageLoader{}
	pageFuncs   = template.FuncMap{}
)

// uiTemplates are the parsed templates: one per page, plus the login and error sheet.
type uiTemplates struct {
	pages   map[string]*template.Template
	scripts map[string]bool
	sheet   *template.Template
	etags   map[string]string // ETag of each file under /ui/ and /static/
}

// loadTemplates parses the embedded templates. They are part of the binary, so an error is
// a programming error (the tests catch it).
func loadTemplates(version string) *uiTemplates {
	icons := spriteIcons()
	funcs := template.FuncMap{
		// icon: a symbol of ui/icons.svg (site/bausteine/symbole.html); a typo fails the page test
		"icon": func(name string) (template.HTML, error) {
			if !icons[name] {
				return "", fmt.Errorf("icon %q is not in ui/icons.svg", name)
			}
			return template.HTML(`<svg class="pk-icon" aria-hidden="true"><use href="/ui/icons.svg?v=` +
				template.HTMLEscapeString(version) + `#` + name + `"/></svg>`), nil
		},
		"json": func(v any) (string, error) {
			b, err := json.Marshal(v)
			return string(b), err
		},
		"dict": func(kv ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				m[kv[i].(string)] = kv[i+1]
			}
			return m
		},
		"pagePath": pagePath,
		"num":      formatInt,
		// dateTime: unix milliseconds as "15.12.2026, 04:10" (the server's time zone, TZ)
		"dateTime": func(ms int64) string {
			if ms <= 0 {
				return "–"
			}
			return time.UnixMilli(ms).Format("02.01.2006, 15:04")
		},
	}
	for name, f := range pageFuncs {
		funcs[name] = f
	}
	t := &uiTemplates{pages: map[string]*template.Template{}, scripts: map[string]bool{}}
	base := template.Must(template.New("").Funcs(funcs).ParseFS(web.FS, "templates/layout.html", "templates/partials.html"))
	keys := []string{accountKey}
	for _, item := range ManifestFor("").Menu {
		keys = append(keys, item.Key)
	}
	for _, key := range keys {
		t.pages[key] = template.Must(template.Must(base.Clone()).ParseFS(web.FS, "templates/pages/"+key+".html"))
		if _, err := fs.Stat(web.FS, "static/pages/"+key+".js"); err == nil {
			t.scripts[key] = true
		}
	}
	t.sheet = template.Must(template.New("").Funcs(funcs).ParseFS(web.FS, "templates/layout.html", "templates/login.html"))
	t.etags = assetTags()
	return t
}

// spriteIcons: the symbols of ui/icons.svg.
func spriteIcons() map[string]bool {
	b, err := fs.ReadFile(web.FS, "ui/icons.svg")
	if err != nil {
		panic(err)
	}
	icons := map[string]bool{}
	for _, m := range regexp.MustCompile(`<symbol[^>]* id="([a-z0-9-]+)"`).FindAllSubmatch(b, -1) {
		icons[string(m[1])] = true
	}
	if len(icons) == 0 {
		panic("ui/icons.svg has no symbols")
	}
	return icons
}

// assetTags: an ETag per embedded file of ui/ and static/, so a request without the version
// (fonts.css loads the fonts, a stale tab) revalidates instead of keeping an old file.
func assetTags() map[string]string {
	tags := map[string]string{}
	err := fs.WalkDir(web.FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasPrefix(p, "ui/") || strings.HasPrefix(p, "static/")) {
			return err
		}
		b, err := fs.ReadFile(web.FS, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		tags["/"+p] = `"` + hex.EncodeToString(sum[:8]) + `"`
		return nil
	})
	if err != nil {
		panic(err)
	}
	return tags
}

// formatInt writes an integer the German way (1.234.567).
func formatInt(v any) string {
	var n int64
	switch x := v.(type) {
	case int:
		n = int64(x)
	case int64:
		n = x
	case float64:
		n = int64(x)
	default:
		return fmt.Sprint(v)
	}
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte('.')
		}
		b.WriteRune(c)
	}
	if neg {
		return "−" + b.String()
	}
	return b.String()
}

// pagePath is the address of a page key.
func pagePath(key string) string {
	if key == "overview" {
		return "/"
	}
	return "/" + key
}

// accountKey is the page of the user menu ("Passkeys"), no menu page.
const accountKey = "account"

func pageKey(p string) (string, bool) {
	if p == "/"+accountKey {
		return accountKey, true
	}
	for _, item := range ManifestFor("").Menu {
		if pagePath(item.Key) == p {
			return item.Key, true
		}
	}
	return "", false
}

func initials(user string) string {
	var out []rune
	for _, r := range user {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			out = append(out, unicode.ToUpper(r))
			if len(out) == 2 {
				break
			}
		}
	}
	return string(out)
}

// handlePage renders a page of the interface (standalone; GET and HEAD).
func (a *API) handlePage(w http.ResponseWriter, r *http.Request) {
	key, ok := pageKey(r.URL.Path)
	if !ok {
		a.uiNotFound(w, r)
		return
	}
	s, ok := a.sessionFromCookie(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	v := view{Key: key, Title: "Passkeys", Version: a.d.Version, User: s.user.Username, Initials: initials(s.user.Username),
		CSRF: deriveToken(s.token, "csrf"), Demo: a.d.Demo, Script: a.ui.scripts[key]}
	for _, item := range ManifestFor(a.d.Version).Menu {
		v.Nav = append(v.Nav, navItem{Key: item.Key, Path: pagePath(item.Key), Label: item.Label, Icon: item.Icon})
		if item.Key == key {
			v.Title = item.Label
		}
	}
	if load := pageLoaders[key]; load != nil {
		v.Data = load(a, r)
	}
	var buf bytes.Buffer
	if err := a.ui.pages[key].ExecuteTemplate(&buf, "layout", v); err != nil {
		slog.Error("api: page", "page", key, "error", err)
		a.errorPage(w, r, http.StatusInternalServerError)
		return
	}
	writePage(w, r, http.StatusOK, buf.Bytes())
}

// apiGet calls the API in-process with the request's session; the answer lands in v. It
// returns the API's error message ("" on success).
func (a *API) apiGet(r *http.Request, path string, v any) string {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, path, nil)
	if err != nil {
		return msgInternal
	}
	req.Header.Set("Cookie", r.Header.Get("Cookie"))
	req.Header.Set("Accept", "application/json")
	req.RemoteAddr = r.RemoteAddr
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &e) != nil || e.Error == "" {
			e.Error = fmt.Sprintf("Fehler %d.", rec.Code)
		}
		return e.Error
	}
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		slog.Error("api: page data", "path", path, "error", err)
		return "Die Antwort von PK95 DNS ist nicht lesbar."
	}
	return ""
}

// writePage answers an HTML page; it carries the CSRF token of the session, so no caching.
func writePage(w http.ResponseWriter, r *http.Request, status int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", uiCSP)
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// errorPages: what each error of the web interface says and the one way on.
var errorPages = map[int]errorView{
	http.StatusForbidden: {Title: "Kein Zugriff", Text: "Diese Seite ist für dein Konto gesperrt.", Href: "/", Button: "Zur Übersicht"},
	http.StatusNotFound: {Title: "Diese Seite gibt es nicht", Text: "Vielleicht ist die Adresse falsch geschrieben. Alle Seiten von PK95 DNS erreichst du über die Übersicht.",
		Href: "/", Button: "Zur Übersicht"},
	419: {Title: "Formular abgelaufen", Text: "Das Formular war zu lange offen oder du bist inzwischen abgemeldet. Lade die Seite neu und versuche es noch einmal.",
		Href: "/", Button: "Neu laden"},
	http.StatusTooManyRequests: {Title: "Zu viele Versuche", Text: "Zum Schutz vor fremden Zugriffen ist die Anmeldung kurz gesperrt.", Href: "/login", Button: "Zur Anmeldung"},
	http.StatusInternalServerError: {Title: "Da ist etwas schiefgelaufen", Text: "Der Fehler liegt an PK95 DNS, nicht an dir. Kommt er wieder, steht der Grund im Protokoll.",
		Href: "", Button: "Neu laden"},
}

// errorPage writes the error page of code; text replaces the standard text when not empty.
func (a *API) errorPage(w http.ResponseWriter, r *http.Request, code int, text ...string) {
	v, ok := errorPages[code]
	if !ok {
		v = errorPages[http.StatusInternalServerError]
	}
	v.Version, v.Code = a.d.Version, code
	if len(text) > 0 && text[0] != "" {
		v.Text = text[0]
	}
	var buf bytes.Buffer
	if err := a.ui.sheet.ExecuteTemplate(&buf, "error", v); err != nil {
		slog.Error("api: error page", "code", code, "error", err)
		http.Error(w, v.Title, code)
		return
	}
	writePage(w, r, code, buf.Bytes())
}

// wantsPage: a browser opening a page; scripts and other clients get plain answers.
func wantsPage(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.Contains(r.Header.Get("Accept"), "text/html")
}

// uiNotFound answers an unknown address: a browser gets the error page, others plain text.
func (a *API) uiNotFound(w http.ResponseWriter, r *http.Request) {
	if wantsPage(r) {
		a.errorPage(w, r, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("Nicht gefunden.\n"))
}

// handleAsset serves the design package (/ui/…) and the app's own files (/static/…). The
// pages link ?v=<version>: kept a week; anything else (the fonts of fonts.css) revalidates by
// its ETag, so an update never shows an old file.
func (a *API) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if !strings.HasPrefix(name, "ui/") && !strings.HasPrefix(name, "static/") || strings.HasSuffix(r.URL.Path, "/") {
		a.uiNotFound(w, r)
		return
	}
	data, err := fs.ReadFile(web.FS, name)
	if err != nil {
		a.uiNotFound(w, r)
		return
	}
	switch path.Ext(name) {
	case ".js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	case ".woff2":
		w.Header().Set("Content-Type", "font/woff2")
	default:
		if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
	}
	if v := r.URL.Query().Get("v"); v != "" && v == a.d.Version {
		w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if tag := a.ui.etags["/"+name]; tag != "" {
		w.Header().Set("ETag", tag)
	}
	http.ServeContent(w, r, name, a.d.StartedAt, bytes.NewReader(data))
}

// --- Login and logout -----------------------------------------------------------

// loginSecret returns the value of the login cookie of the request, or "".
func loginSecret(r *http.Request) string {
	if c, err := r.Cookie(loginCookie); err == nil && len(c.Value) >= 32 && len(c.Value) <= 200 {
		return c.Value
	}
	return ""
}

// ensureLoginSecret returns the value of the login cookie, setting a new cookie when the
// browser has none yet. It binds the CSRF token of the login page and its passkey challenges.
func (a *API) ensureLoginSecret(w http.ResponseWriter, r *http.Request) (string, error) {
	if v := loginSecret(r); v != "" {
		return v, nil
	}
	v, err := newSessionToken()
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name: loginCookie, Value: v, Path: "/login",
		HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode,
	})
	return v, nil
}

// loginFormToken returns the CSRF token of the login form, setting the login cookie when
// the browser has none yet.
func (a *API) loginFormToken(w http.ResponseWriter, r *http.Request) (string, error) {
	v, err := a.ensureLoginSecret(w, r)
	if err != nil {
		return "", err
	}
	return deriveToken(v, "login"), nil
}

// validLoginCSRF checks the CSRF token of a request from the login page (form field or header).
func validLoginCSRF(r *http.Request) bool {
	v := loginSecret(r)
	return v != "" && tokenEqual(submittedCSRF(r), deriveToken(v, "login"))
}

// clearLoginCookie removes the login cookie after a successful login.
func clearLoginCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: "", Path: "/login", MaxAge: -1,
		HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode})
}

func (a *API) renderLogin(w http.ResponseWriter, r *http.Request, status int, username, msg string, remember bool) {
	tok, err := a.loginFormToken(w, r)
	if err != nil {
		a.errorPage(w, r, http.StatusInternalServerError)
		return
	}
	tagline := loginTagline
	if username == "" {
		username = adminUser
	}
	if a.d.Demo {
		tagline = demoTagline
		if username == adminUser {
			username = demoUser
		}
	}
	var buf bytes.Buffer
	if err := a.ui.sheet.ExecuteTemplate(&buf, "login", loginData{Version: a.d.Version, CSRF: tok,
		Username: username, Error: msg, Tagline: tagline, Remember: remember, Demo: a.d.Demo}); err != nil {
		slog.Error("api: login page", "error", err)
		a.errorPage(w, r, http.StatusInternalServerError)
		return
	}
	writePage(w, r, status, buf.Bytes())
}

// handleLoginPage: GET /login (signed in: on to the overview).
func (a *API) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.sessionFromCookie(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	a.renderLogin(w, r, http.StatusOK, "", "", false)
}

// handleLoginForm: POST /login with username, password, remember ("1": "Angemeldet bleiben")
// and csrf_token (form fields).
func (a *API) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.renderLogin(w, r, http.StatusBadRequest, "", "Die Anfrage konnte nicht gelesen werden.", false)
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	remember := r.PostFormValue("remember") == "1"
	if !validLoginCSRF(r) {
		a.renderLogin(w, r, http.StatusForbidden, username, msgLoginStale, remember)
		return
	}
	u, status, msg := a.authenticate(r, username, r.PostFormValue("password"))
	if status == http.StatusTooManyRequests {
		a.errorPage(w, r, status, errorPages[status].Text+" "+msg)
		return
	}
	if status != http.StatusOK {
		if status == http.StatusInternalServerError || status == 0 {
			msg = msgInternal
			status = http.StatusInternalServerError
		}
		a.renderLogin(w, r, status, username, msg, remember)
		return
	}
	if err := a.startSession(w, r, u, remember, true); err != nil {
		internalError(w, r, err)
		return
	}
	clearLoginCookie(w, r)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handleLogoutForm: POST /logout with csrf_token (form field or header).
func (a *API) handleLogoutForm(w http.ResponseWriter, r *http.Request) {
	if s, ok := a.sessionFromCookie(r); ok {
		if !validCSRF(r, s) {
			a.errorPage(w, r, 419)
			return
		}
		if err := a.d.Store.DeleteSession(s.tokenHash); err != nil {
			internalError(w, r, err)
			return
		}
	}
	a.setSessionCookie(w, r, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
