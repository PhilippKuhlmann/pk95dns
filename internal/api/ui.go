package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"unicode"

	"pk95dns/web"
)

// The standalone web interface (PK95 UI kit, docs/api.md → Web interface): server-rendered
// page frame and login, pages that call the JSON API with the session cookie and the CSRF
// token. In Core mode none of these routes exist; "/" stays the Core note.

// uiCSP is the Content-Security-Policy of the HTML pages of the interface. The kit's Alpine
// (ui/pk95.js, the standard build) evaluates its x-* expressions with new Function(), so the
// pages allow 'unsafe-eval'; inline scripts stay forbidden. JSON answers keep csp.
const uiCSP = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; " +
	"script-src 'self' 'unsafe-eval'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

const (
	// loginCookie carries a random value that binds the CSRF token of the login form.
	loginCookie = "pk95dns_login"
	csrfHeader  = "X-CSRF-Token"
	csrfField   = "csrf_token"

	msgCSRF       = "Ungültiges oder fehlendes CSRF-Token. Bitte lade die Seite neu."
	msgLoginStale = "Die Anmeldeseite war nicht mehr gültig. Bitte melde dich erneut an."
	loginTagline  = "Benutzer admin. Beim ersten Start steht das Passwort in der Datei initial-admin-password im Datenordner."
	demoTagline   = "Eine Demo mit den Beispieldaten der Muster GmbH. Ein Neustart setzt alles zurück."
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

type navItem struct {
	Href, Label string
	Icon        template.HTML
	Active      bool
}

type pageData struct {
	Key, Title, AppID, AppName, Version string
	User, Initials, CSRF                string
	Nav                                 []navItem
	Demo                                bool // the demo banner (PK95:DEMO in layout.html)
}

type loginData struct {
	AppID, AppName, Version, CSRF, Username, Error, Tagline string
	Remember                                                bool
	Demo                                                    bool // the demo login (PK95:DEMO in login.html)
}

// uiTemplates are the parsed page templates: one per menu key, plus the login page.
type uiTemplates struct {
	pages map[string]*template.Template
	login *template.Template
	icons map[string]string
}

// loadTemplates parses the embedded templates. They are part of the binary, so an error is
// a programming error (the tests catch it).
func loadTemplates() *uiTemplates {
	icons := map[string]string{}
	data, err := fs.ReadFile(web.FS, "ui/icons.json")
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(data, &icons); err != nil {
		panic(err)
	}
	funcs := template.FuncMap{"icon": iconFunc(icons), "cls": classFunc}
	t := &uiTemplates{pages: map[string]*template.Template{}, icons: icons}
	for _, item := range ManifestFor("").Menu {
		t.pages[item.Key] = template.Must(template.New("layout.html").Funcs(funcs).
			ParseFS(web.FS, "templates/layout.html", "templates/partials.html", "templates/pages/"+item.Key+".html"))
	}
	// /account (user menu → "Passkeys") is no menu page.
	t.pages[accountKey] = template.Must(template.New("layout.html").Funcs(funcs).
		ParseFS(web.FS, "templates/layout.html", "templates/partials.html", "templates/pages/"+accountKey+".html"))
	t.login = template.Must(template.New("login.html").Funcs(funcs).ParseFS(web.FS, "templates/login.html"))
	return t
}

// iconFunc renders an icon of the kit (Heroicons outline, ui/icons.json) like Core's x-icon:
// {{icon "refresh" "h-4 w-4"}}, optionally with a stroke width: {{icon "plus" "h-4 w-4" "2.2"}}.
func iconFunc(icons map[string]string) func(name, class string, sw ...string) (template.HTML, error) {
	return func(name, class string, sw ...string) (template.HTML, error) {
		d, ok := icons[name]
		if !ok {
			return "", fmt.Errorf("unknown icon %q", name)
		}
		width := "1.5"
		if len(sw) > 0 {
			width = sw[0]
		}
		cls := strings.TrimSpace("w-5 h-5 " + class)
		// name, class and width come from the templates, d from the embedded icon set.
		return template.HTML(`<svg class="` + template.HTMLEscapeString(cls) + `" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="` +
			template.HTMLEscapeString(width) + `" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" d="` +
			template.HTMLEscapeString(d) + `" /></svg>`), nil
	}
}

// Class sets of Core's Blade components (x-input.button, x-panel, x-callout, x-field …), so
// the pages use the same classes as in Core: class="{{cls "btn-gray"}}".
const (
	btnBase  = "items-center justify-center gap-1.5 rounded-lg font-DINPro-bold shadow-xs transition-colors focus:outline-hidden focus:ring-2 focus:ring-offset-2 disabled:opacity-50 dark:focus:ring-offset-gray-800"
	btnMd    = "inline-flex px-4 py-2 text-sm"
	btnSm    = "inline-flex px-3 py-1.5 text-xs"
	btnFeld  = "inline-flex shrink-0 whitespace-nowrap px-3 py-2 text-sm leading-6 border border-transparent"
	btnBlue  = "bg-cerulean-600 text-white hover:bg-cerulean-700 focus:ring-cerulean-500"
	btnGray  = "bg-white text-gray-700 border border-gray-300 hover:bg-gray-50 focus:ring-cerulean-500 dark:bg-gray-700 dark:text-gray-200 dark:border-gray-600 dark:hover:bg-gray-600"
	panelCls = "rounded-xl border border-gray-200 bg-white shadow-xs dark:border-gray-700 dark:bg-gray-800"
)

var uiClasses = map[string]string{
	"btn":           btnBase + " " + btnMd + " " + btnBlue,
	"btn-gray":      btnBase + " " + btnMd + " " + btnGray,
	"btn-sm":        btnBase + " " + btnSm + " " + btnBlue,
	"btn-sm-gray":   btnBase + " " + btnSm + " " + btnGray,
	"btn-feld":      btnBase + " " + btnFeld + " " + btnBlue,
	"btn-feld-gray": btnBase + " " + btnFeld + " " + btnGray,
	"panel":         panelCls + " p-5",
	"panel-0":       panelCls,
	"panel-weit":    panelCls + " p-10",
	"callout":       "flex flex-wrap items-center justify-between gap-3 p-4 shadow-xs transition rounded-xl border border-amber-300 bg-amber-50 dark:border-amber-700/60 dark:bg-amber-900/20",
	"callout-title": "font-DINPro-bold text-amber-900 dark:text-amber-200",
	"callout-text":  "text-sm text-amber-800 dark:text-amber-300",
	"page-head":     "flex flex-wrap w-full items-center justify-between gap-3 px-3 pt-4 pb-1",
	"h1":            "flex flex-wrap items-center gap-3 text-2xl font-CoconPro text-gray-900 dark:text-gray-100",
	"sub":           "mt-0.5 text-sm text-gray-500 dark:text-gray-400",
	"actions":       "flex flex-wrap items-center gap-2 sm:gap-3",
	"card":          "font-DINPro-bold text-gray-900 dark:text-gray-100",
	"intro":         "mt-1 text-sm text-gray-500 dark:text-gray-400",
	"muted":         "text-xs text-gray-500 dark:text-gray-400",
	"field":         "flex min-w-0 flex-col",
	"field-head":    "flex min-h-5 items-center justify-between gap-2",
	"label":         "block font-medium text-sm text-gray-900 dark:text-gray-100",
	"hilfe":         "mt-1 block text-xs text-gray-500 dark:text-gray-400",
	"check-label":   "mt-1 inline-flex items-start gap-2",
	"check":         "mt-0.5 rounded border-gray-300 text-cerulean-600 focus:ring-cerulean-500 dark:border-gray-600 dark:bg-gray-700",
	"check-text":    "text-sm text-gray-700 dark:text-gray-300",
	"check-hilfe":   "block text-xs text-gray-500 dark:text-gray-400",
	"form-section":  "flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-4 mt-6 dark:border-gray-700",
	"section-title": "text-xs font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400",
	"thead":         "border-b border-gray-200 text-xs uppercase tracking-wide text-gray-500 dark:border-gray-700 dark:text-gray-400",
	"tbody":         "divide-y divide-gray-100 dark:divide-gray-700",
	"table":         "w-full text-left text-sm text-gray-900 dark:text-gray-100",
	"filter-input":  "rounded-lg border-gray-300 bg-white py-2 text-sm text-gray-900 dark:border-gray-700 dark:bg-gray-800 dark:text-gray-100",
	"filter-select": "rounded-lg border-gray-300 bg-white py-2 pl-3 pr-10 text-sm text-gray-900 dark:border-gray-700 dark:bg-gray-800 dark:text-gray-100",
	"link":          "text-sm text-cerulean-700 hover:underline dark:text-cerulean-300",
	"switch":        "relative inline-flex h-6 w-11 shrink-0 items-center rounded-md p-[3px] transition-colors focus:outline-hidden focus:ring-2 focus:ring-cerulean-500 focus:ring-offset-2 dark:focus:ring-offset-gray-800",
	"empty":         "border-t border-gray-100 px-4 py-3 text-sm text-gray-500 dark:border-gray-700 dark:text-gray-400",
	"row-table":     "w-full border-t border-gray-100 text-left text-sm text-gray-900 dark:border-gray-700 dark:text-gray-100",
	"segments":      "flex rounded-lg border border-gray-200 bg-white p-0.5 dark:border-gray-700 dark:bg-gray-800",
	"chips":         "flex flex-wrap gap-1",
	"menu":          "absolute right-0 z-20 mt-1 w-52 rounded-lg border border-gray-200 bg-white py-1 shadow-lg dark:border-gray-700 dark:bg-gray-800",
	"menu-item":     "block w-full px-4 py-2 text-left text-sm text-gray-700 hover:bg-gray-100 dark:text-gray-200 dark:hover:bg-gray-700",
	"search":        "w-full rounded-lg border border-gray-300 bg-white py-2 pl-8 pr-3 text-sm text-gray-900 placeholder:text-gray-400 focus:border-cerulean-500 focus:ring-cerulean-500 dark:border-gray-600 dark:bg-gray-900 dark:text-gray-100",
	"search-icon":   "pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-400",
	"chip-legend":   "flex items-center gap-1.5",
	"list-tile":     "rounded-xl border border-gray-200 bg-white p-4 shadow-xs dark:border-gray-700 dark:bg-gray-800",
	"empty-dashed":  "m-4 flex flex-col items-center gap-2 rounded-xl border border-dashed border-gray-300 px-4 py-6 text-center dark:border-gray-600",
	"input":         "rounded-lg shadow-xs dark:bg-gray-700 dark:text-gray-100 disabled:opacity-60 border-gray-300 dark:border-gray-700 focus:border-cerulean-500 focus:ring-cerulean-500",
	"select":        "w-full rounded-lg border bg-white px-3 py-2 text-base shadow-xs dark:bg-gray-700 text-gray-900 dark:text-gray-100 disabled:opacity-60 border-gray-300 dark:border-gray-700 focus:border-cerulean-500 dark:focus:border-cerulean-500 focus:ring-cerulean-500",
	"textarea":      "w-full min-w-0 resize-y font-mono text-xs leading-relaxed rounded-lg shadow-xs dark:bg-gray-700 dark:text-gray-100 border-gray-300 dark:border-gray-700 focus:border-cerulean-500 focus:ring-cerulean-500",
}

// classFunc returns a class set of uiClasses (an unknown name is a template error).
func classFunc(name string) (string, error) {
	c, ok := uiClasses[name]
	if !ok {
		return "", fmt.Errorf("unknown class set %q", name)
	}
	return c, nil
}

// --- Pages ----------------------------------------------------------------------

// pagePath is the address of a menu page: the overview is "/", the others "/<key>".
func pagePath(key string) string {
	if key == "overview" {
		return "/"
	}
	return "/" + key
}

// accountKey is the page /account: the passkeys of the user (behind the user menu).
const accountKey = "account"

// pageKey returns the menu key of a page address (or accountKey for /account).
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
		a.uiNotFound(w)
		return
	}
	s, ok := a.sessionFromCookie(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	d := pageData{
		Key: key, AppID: appID, AppName: appName, Version: a.d.Version, Title: "Passkeys",
		User: s.user.Username, Initials: initials(s.user.Username), CSRF: deriveToken(s.token, "csrf"),
		Demo: a.d.Demo,
	}
	for _, item := range ManifestFor(a.d.Version).Menu {
		cls := "shrink-0 transition-colors w-5 h-5 text-gray-400 group-hover:text-cerulean-600 dark:text-gray-500 dark:group-hover:text-cerulean-500"
		if item.Key == key {
			cls = "shrink-0 transition-colors w-5 h-5 text-cerulean-600 dark:text-cerulean-500"
		}
		icon, err := iconFunc(a.ui.icons)(item.Icon, cls)
		if err != nil {
			internalError(w, r, err)
			return
		}
		d.Nav = append(d.Nav, navItem{Href: pagePath(item.Key), Label: item.Label, Icon: icon, Active: item.Key == key})
		if item.Key == key {
			d.Title = item.Label
		}
	}
	a.renderHTML(w, r, http.StatusOK, a.ui.pages[key], d)
}

func (a *API) renderHTML(w http.ResponseWriter, r *http.Request, status int, t *template.Template, data any) {
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		internalError(w, r, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store") // carries the CSRF token of the session
	h.Set("Content-Security-Policy", uiCSP)
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

func (a *API) uiNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("Nicht gefunden.\n"))
}

// handleAsset serves the UI kit (/ui/…) and the app's own script (/static/…).
func (a *API) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if !strings.HasPrefix(name, "ui/") && !strings.HasPrefix(name, "static/") {
		a.uiNotFound(w)
		return
	}
	data, err := fs.ReadFile(web.FS, name)
	if err != nil {
		a.uiNotFound(w)
		return
	}
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	switch path.Ext(name) {
	case ".js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	case ".json":
		w.Header().Set("Content-Type", "application/json")
	case ".woff2":
		w.Header().Set("Content-Type", "font/woff2")
	}
	// The files carry no content hash in their names: always revalidate.
	w.Header().Set("Cache-Control", "no-cache")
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
		internalError(w, r, err)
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
	a.renderHTML(w, r, status, a.ui.login, loginData{
		AppID: appID, AppName: appName, Version: a.d.Version, CSRF: tok,
		Username: username, Error: msg, Tagline: tagline, Remember: remember, Demo: a.d.Demo,
	})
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
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(msgCSRF + "\n"))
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
