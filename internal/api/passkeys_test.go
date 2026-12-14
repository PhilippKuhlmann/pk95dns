package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/google/uuid"
)

const (
	testUIURL  = "https://dns.example.com"
	testOrigin = "https://dns.example.com"
	testRPID   = "dns.example.com"
	// testAAGUID is "Chrome on Mac" in the AAGUID list.
	testAAGUID = "adce0002-35bc-c60a-648b-0b25f1f05503"
)

func uiURL(u string) envOpt {
	return func(d *Deps) { d.UIURL = u }
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64url %q: %v", s, err)
	}
	return b
}

// softKey is a software authenticator: an ES256 key pair with a discoverable credential.
type softKey struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	credID []byte
	aaguid uuid.UUID
	count  uint32 // signature counter of the next assertion - 1
	fixed  bool   // the counter stays 0 (as most passkey providers)
	handle []byte // user handle of the registration
}

func newSoftKey(t *testing.T) *softKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &softKey{t: t, key: k, credID: id, aaguid: uuid.MustParse(testAAGUID)}
}

func (k *softKey) cose() []byte {
	x := k.key.PublicKey.X.FillBytes(make([]byte, 32))
	y := k.key.PublicKey.Y.FillBytes(make([]byte, 32))
	b, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		k.t.Fatal(err)
	}
	return b
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// Authenticator data flags: user present, user verified, backup eligible and state, attested data.
const flagsBase = 0x01 | 0x04 | 0x08 | 0x10

func authData(rpID string, flags byte, count uint32) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append(h[:], flags)
	return binary.BigEndian.AppendUint32(out, count)
}

// attestation answers creation options as navigator.credentials.create() does (fmt "none").
func (k *softKey) attestation(opts map[string]any, origin string) map[string]any {
	k.handle = unb64(k.t, opts["user"].(map[string]any)["id"].(string))
	rpID := opts["rp"].(map[string]any)["id"].(string)
	ad := authData(rpID, flagsBase|0x40, k.count)
	ad = append(ad, k.aaguid[:]...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(k.credID)))
	ad = append(ad, k.credID...)
	ad = append(ad, k.cose()...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	if err != nil {
		k.t.Fatal(err)
	}
	return map[string]any{
		"id": b64(k.credID), "rawId": b64(k.credID), "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64(clientData("webauthn.create", opts["challenge"].(string), origin)),
			"attestationObject": b64(att),
			"transports":        []string{"hybrid", "internal"},
		},
	}
}

// assertion answers request options as navigator.credentials.get() does.
func (k *softKey) assertion(challenge, rpID, origin string) map[string]any {
	if !k.fixed {
		k.count++
	}
	ad := authData(rpID, flagsBase, k.count)
	cd := clientData("webauthn.get", challenge, origin)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		k.t.Fatal(err)
	}
	return map[string]any{
		"id": b64(k.credID), "rawId": b64(k.credID), "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig), "userHandle": b64(k.handle),
		},
	}
}

// optionsOf returns "options" of an options answer.
func optionsOf(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	expect(t, w, 200)
	o, ok := jsonMap(t, w)["options"].(map[string]any)
	if !ok {
		t.Fatalf("no options: %s", w.Body)
	}
	return o
}

// registerPasskey adds k with name over /account (session with a confirmed password).
func (e *env) registerPasskey(k *softKey, name string) *httptest.ResponseRecorder {
	e.t.Helper()
	opts := optionsOf(e.t, e.do("GET", "/account/passkeys/options", nil))
	return e.do("POST", "/account/passkeys", map[string]any{"name": name, "credential": k.attestation(opts, testOrigin)})
}

// loginCeremony opens the login page without a session and fetches login options: the login
// cookie, the CSRF token of the page and the challenge.
func (e *env) loginCeremony() (*http.Cookie, string, string) {
	e.t.Helper()
	saved := e.cookie
	e.cookie = nil
	defer func() { e.cookie = saved }()
	c, tok := e.loginPage()
	opts := optionsOf(e.t, e.do("GET", "/login/passkey/options", nil, withCookie(c)))
	return c, tok, opts["challenge"].(string)
}

// postPasskeyLogin sends an assertion as the login page does (no session cookie).
func (e *env) postPasskeyLogin(c *http.Cookie, tok string, credential any, remember bool, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	saved := e.cookie
	e.cookie = nil
	defer func() { e.cookie = saved }()
	opts = append([]reqOpt{withCookie(c), header(csrfHeader, tok)}, opts...)
	return e.do("POST", "/login/passkey", map[string]any{"credential": credential, "remember": remember}, opts...)
}

// passkeyLogin signs in with k; the answer of POST /login/passkey.
func (e *env) passkeyLogin(k *softKey, remember bool, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	c, tok, ch := e.loginCeremony()
	return e.postPasskeyLogin(c, tok, k.assertion(ch, testRPID, testOrigin), remember, opts...)
}

func TestRelyingParty(t *testing.T) {
	for _, tc := range []struct{ in, rpID, origin, msg string }{
		{"https://dns.example.com", "dns.example.com", "https://dns.example.com", ""},
		{" https://DNS.Example.com/ ", "dns.example.com", "https://dns.example.com", ""},
		{"https://dns.example.com:443/pfad?x=1", "dns.example.com", "https://dns.example.com", ""},
		{"https://dns.example.com:8443", "dns.example.com", "https://dns.example.com:8443", ""},
		{"http://localhost:18053", "localhost", "http://localhost:18053", ""},
		{"http://dns.localhost", "dns.localhost", "http://dns.localhost", ""},
		{"", "", "", msgPasskeysUnset},
		{"http://dns.example.com", "", "", msgPasskeysHTTP},
		{"http://127.0.0.1:8053", "", "", msgPasskeysIP},
		{"https://192.0.2.10", "", "", msgPasskeysIP},
		{"https://[2001:db8::1]:8443", "", "", msgPasskeysIP},
		{"ftp://dns.example.com", "", "", msgPasskeysBadURL},
		{"dns.example.com", "", "", msgPasskeysBadURL},
		{"https://user:pw@dns.example.com", "", "", msgPasskeysBadURL},
		{"https://", "", "", msgPasskeysBadURL},
	} {
		rpID, origin, msg := relyingParty(tc.in)
		if rpID != tc.rpID || origin != tc.origin || msg != tc.msg {
			t.Errorf("relyingParty(%q) = %q %q %q, want %q %q %q", tc.in, rpID, origin, msg, tc.rpID, tc.origin, tc.msg)
		}
	}
}

// passkeyPaths are the JSON paths of passkeys with a valid-looking body.
var passkeyPaths = []struct {
	method, path string
	body         any
}{
	{"GET", "/login/passkey/options", nil},
	{"POST", "/login/passkey", map[string]any{"credential": map[string]any{}, "remember": false}},
	{"GET", "/account/passkeys", nil},
	{"GET", "/account/passkeys/options", nil},
	{"POST", "/account/passkeys", map[string]any{"name": "x", "credential": map[string]any{}}},
	{"DELETE", "/account/passkeys/1", nil},
	{"POST", "/account/confirm", map[string]any{"password": "start-password-123"}},
}

// Without PK95_UI_URL, or with an address that can not have passkeys, every passkey path
// answers 404 with the reason; the pages stay.
func TestPasskeysOff(t *testing.T) {
	for in, want := range map[string]string{
		"":                       msgPasskeysUnset,
		"http://dns.example.com": msgPasskeysHTTP,
		"https://192.0.2.10":     msgPasskeysIP,
		"not an address":         msgPasskeysBadURL,
	} {
		e := newEnv(t, uiURL(in))
		e.login()
		for _, p := range passkeyPaths {
			w := e.do(p.method, p.path, p.body)
			if w.Code != http.StatusNotFound || errorOf(t, w) != want {
				t.Errorf("%q: %s %s = %d %s", in, p.method, p.path, w.Code, w.Body)
			}
			if cookieOf(w, loginCookie) != nil {
				t.Errorf("%q: %s %s sets the login cookie", in, p.method, p.path)
			}
		}
		// the page asks the server and shows the reason; the login page hides the button itself
		w := e.do("GET", "/account", nil)
		expect(t, w, 200)
		if !strings.Contains(w.Body.String(), `x-data="pk95Passkeys"`) {
			t.Errorf("%q: account page %s", in, w.Body)
		}
	}
}

func TestPasskeyLoginOptions(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	// the login page sets the cookie; options without one set it as well
	w := e.do("GET", "/login/passkey/options", nil)
	if c := cookieOf(w, loginCookie); c == nil || c.Path != "/login" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("login cookie %+v", c)
	}
	o := optionsOf(t, w)
	if len(unb64(t, o["challenge"].(string))) < 16 || o["rpId"] != testRPID || o["userVerification"] != "preferred" ||
		o["timeout"] != float64(120000) {
		t.Errorf("options %v", o)
	}
	if ac, ok := o["allowCredentials"].([]any); !ok || len(ac) != 0 {
		t.Errorf("allowCredentials %v", o["allowCredentials"])
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") != csp {
		t.Errorf("headers %v", w.Header())
	}
	// every call a new challenge
	c, _, ch1 := e.loginCeremony()
	o2 := optionsOf(t, e.do("GET", "/login/passkey/options", nil, withCookie(c)))
	if o2["challenge"] == ch1 {
		t.Error("challenge reused")
	}
}

func TestPasskeyCreateOptions(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.login()
	o := optionsOf(t, e.do("GET", "/account/passkeys/options", nil))
	rp := o["rp"].(map[string]any)
	user := o["user"].(map[string]any)
	sel := o["authenticatorSelection"].(map[string]any)
	if rp["id"] != testRPID || rp["name"] != "PK95 DNS" || user["name"] != "admin" || user["displayName"] != "admin" ||
		len(unb64(t, user["id"].(string))) != 32 || o["attestation"] != "none" ||
		sel["residentKey"] != "required" || sel["requireResidentKey"] != true || sel["userVerification"] != "preferred" ||
		len(unb64(t, o["challenge"].(string))) < 16 || o["excludeCredentials"] != nil {
		t.Errorf("options %v", o)
	}
	// the user handle stays the same; existing passkeys are excluded
	k := newSoftKey(t)
	expect(t, e.registerPasskey(k, "MacBook"), 201)
	o2 := optionsOf(t, e.do("GET", "/account/passkeys/options", nil))
	if o2["user"].(map[string]any)["id"] != user["id"] || o2["challenge"] == o["challenge"] {
		t.Errorf("second options %v", o2)
	}
	ex, _ := o2["excludeCredentials"].([]any)
	if len(ex) != 1 || ex[0].(map[string]any)["id"] != b64(k.credID) {
		t.Errorf("excludeCredentials %v", o2["excludeCredentials"])
	}
}

// The whole way: add a passkey, sign in with it, confirm the password, remove it.
func TestPasskeyCeremony(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.login()
	w := e.do("GET", "/account/passkeys", nil)
	expect(t, w, 200)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Errorf("empty list %s", w.Body)
	}

	k := newSoftKey(t)
	w = e.registerPasskey(k, "  MacBook  ")
	expect(t, w, 201)
	var created passkeyJSON
	decodeBody(t, w, &created)
	if created.ID == 0 || created.Name != "MacBook" || created.Authenticator != "Chrome on Mac" ||
		created.CreatedAt != e.now.Unix() || created.LastUsedAt != 0 {
		t.Errorf("created %+v", created)
	}
	// the same credential again
	expect(t, e.registerPasskey(k, "Doppelt"), 422)

	// stored: id, key, counter, transports, AAGUID; never the private part (there is none)
	p, err := e.st.PasskeyByCredentialID(k.credID)
	if err != nil || p.Name != "MacBook" || len(p.PublicKey) == 0 || strings.Join(p.Transports, ",") != "hybrid,internal" ||
		uuid.UUID(p.AAGUID) != k.aaguid || !p.BackupEligible || !p.BackupState {
		t.Fatalf("stored %+v %v", p, err)
	}

	// sign in with the passkey
	e.now = e.now.Add(time.Minute)
	w = e.passkeyLogin(k, false)
	expect(t, w, 200)
	if m := jsonMap(t, w); m["redirect"] != "/" {
		t.Errorf("answer %v", m)
	}
	s := sessionCookieOf(t, w)
	if s.MaxAge != 0 || !s.HttpOnly || s.SameSite != http.SameSiteStrictMode || strings.Contains(setCookieLine(w, sessionCookie), "Max-Age") {
		t.Errorf("session cookie %+v", s)
	}
	if lc := cookieOf(w, loginCookie); lc == nil || lc.MaxAge >= 0 {
		t.Errorf("login cookie not removed: %+v", lc)
	}
	e.cookie = s
	expect(t, e.do("GET", "/api/me", nil), 200)
	expect(t, e.do("GET", "/account", nil), 200)
	var list []passkeyJSON
	w = e.do("GET", "/account/passkeys", nil)
	decodeBody(t, w, &list)
	if len(list) != 1 || list[0].LastUsedAt != e.now.Unix() || list[0].ID != created.ID {
		t.Errorf("list %+v", list)
	}
	if p, _ := e.st.PasskeyByCredentialID(k.credID); p.SignCount != k.count {
		t.Errorf("sign count %d, want %d", p.SignCount, k.count)
	}

	// a passkey login is no password confirmation: adding and removing answer 423
	expect(t, e.do("GET", "/account/passkeys/options", nil), http.StatusLocked)
	w = e.do("POST", "/account/passkeys", map[string]any{"name": "x", "credential": map[string]any{}})
	expect(t, w, http.StatusLocked)
	if errorOf(t, w) != msgConfirmFirst {
		t.Errorf("423 message %q", errorOf(t, w))
	}
	expect(t, e.do("DELETE", fmtID(created.ID), nil), http.StatusLocked)
	// a wrong password: 422 with Core's text
	w = e.do("POST", "/account/confirm", map[string]any{"password": "falsch"})
	expect(t, w, 422)
	if errorOf(t, w) != "Das Passwort ist falsch." {
		t.Errorf("confirm message %q", errorOf(t, w))
	}
	expect(t, e.do("POST", "/account/confirm", map[string]any{"password": "start-password-123"}), 204)
	expect(t, e.do("GET", "/account/passkeys/options", nil), 200)
	// the confirmation holds 15 minutes
	e.now = e.now.Add(confirmTTL + time.Second)
	expect(t, e.do("DELETE", fmtID(created.ID), nil), http.StatusLocked)
	expect(t, e.do("POST", "/account/confirm", map[string]any{"password": "start-password-123"}), 204)

	// remove (DELETE without a body, as the page sends it)
	w = e.do("DELETE", fmtID(created.ID), nil, header("Content-Type", ""))
	expect(t, w, 204)
	expect(t, e.do("DELETE", fmtID(created.ID), nil), 404)
	expect(t, e.do("DELETE", "/account/passkeys/abc", nil), 404)
	w = e.do("GET", "/account/passkeys", nil)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Errorf("list after delete %s", w.Body)
	}
	// a removed passkey no longer signs in
	w = e.passkeyLogin(k, false, remote("198.51.100.20:1"))
	expect(t, w, 422)
	if errorOf(t, w) != msgPasskeyUnknown {
		t.Errorf("message %q", errorOf(t, w))
	}
}

func fmtID(id int64) string { return "/account/passkeys/" + strconv.FormatInt(id, 10) }

// setCookieLine is the Set-Cookie header of the cookie name.
func setCookieLine(w *httptest.ResponseRecorder, name string) string {
	for _, l := range w.Result().Header.Values("Set-Cookie") {
		if strings.HasPrefix(l, name+"=") {
			return l
		}
	}
	return ""
}

// A password login counts as a confirmation; one of another user's passkeys can not be removed.
func TestPasskeyDeleteOtherUser(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.login()
	k := newSoftKey(t)
	w := e.registerPasskey(k, "MacBook")
	expect(t, w, 201)
	var p passkeyJSON
	decodeBody(t, w, &p)
	e.cookie = nil
	e.createUser("zweiter", "start-password-456")
	w = e.do("POST", "/api/login", map[string]string{"username": "zweiter", "password": "start-password-456"})
	expect(t, w, 200)
	e.cookie = sessionCookieOf(t, w)
	expect(t, e.do("DELETE", fmtID(p.ID), nil), 404)
	w = e.do("GET", "/account/passkeys", nil)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Errorf("other user's list %s", w.Body)
	}
}

func TestPasskeyLoginRejected(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.login()
	k := newSoftKey(t)
	expect(t, e.registerPasskey(k, "MacBook"), 201)
	ip := 0
	nextIP := func() reqOpt { ip++; return remote("198.51.100." + strconv.Itoa(ip) + ":1") }

	check := func(name string, w *httptest.ResponseRecorder, msg string) {
		t.Helper()
		if w.Code != 422 || errorOf(t, w) != msg || cookieOf(w, sessionCookie) != nil {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}

	// unknown passkey (never added here)
	other := newSoftKey(t)
	other.handle = k.handle
	c, tok, ch := e.loginCeremony()
	check("unknown", e.postPasskeyLogin(c, tok, other.assertion(ch, testRPID, testOrigin), false, nextIP()), msgPasskeyUnknown)
	// a user handle that is not the owner's
	c, tok, ch = e.loginCeremony()
	bad := *k
	bad.handle = []byte("someone-else-entirely-0123456789")
	check("foreign handle", e.postPasskeyLogin(c, tok, bad.assertion(ch, testRPID, testOrigin), false, nextIP()), msgPasskeyUnknown)
	k.count = bad.count
	// wrong origin, wrong relying party
	c, tok, ch = e.loginCeremony()
	check("origin", e.postPasskeyLogin(c, tok, k.assertion(ch, testRPID, "https://evil.example.net"), false, nextIP()), msgPasskeyFailed)
	c, tok, ch = e.loginCeremony()
	check("rp id", e.postPasskeyLogin(c, tok, k.assertion(ch, "evil.example.net", testOrigin), false, nextIP()), msgPasskeyFailed)
	// a signature of another key
	c, tok, ch = e.loginCeremony()
	forged := *k
	forged.key = newSoftKey(t).key
	check("signature", e.postPasskeyLogin(c, tok, forged.assertion(ch, testRPID, testOrigin), false, nextIP()), msgPasskeyFailed)
	k.count = forged.count
	// malformed
	c, tok, _ = e.loginCeremony()
	check("malformed", e.postPasskeyLogin(c, tok, map[string]any{"id": "x"}, false, nextIP()), msgPasskeyFailed)
	// a challenge that was never issued, one of another login page, an expired one
	c, tok, _ = e.loginCeremony()
	check("foreign challenge", e.postPasskeyLogin(c, tok, k.assertion(b64([]byte("0123456789abcdef0123")), testRPID, testOrigin), false, nextIP()), msgPasskeyExpired)
	_, _, ch1 := e.loginCeremony()
	c2, tok2, _ := e.loginCeremony()
	check("other page", e.postPasskeyLogin(c2, tok2, k.assertion(ch1, testRPID, testOrigin), false, nextIP()), msgPasskeyExpired)
	c, tok, ch = e.loginCeremony()
	e.now = e.now.Add(challengeTTL + time.Second)
	check("expired", e.postPasskeyLogin(c, tok, k.assertion(ch, testRPID, testOrigin), false, nextIP()), msgPasskeyExpired)

	// single use: the same answer twice
	c, tok, ch = e.loginCeremony()
	answer := k.assertion(ch, testRPID, testOrigin)
	expect(t, e.postPasskeyLogin(c, tok, answer, false, nextIP()), 200)
	check("replay", e.postPasskeyLogin(c, tok, answer, false, nextIP()), msgPasskeyExpired)

	// the signature counter must grow (a copied key) ...
	c, tok, ch = e.loginCeremony()
	k.count -= 2
	check("counter", e.postPasskeyLogin(c, tok, k.assertion(ch, testRPID, testOrigin), false, nextIP()), msgPasskeyCounter)
	k.count += 5
	expect(t, e.passkeyLogin(k, false, nextIP()), 200)
	// ... unless the authenticator has none (always 0)
	z := newSoftKey(t)
	z.fixed = true
	expect(t, e.registerPasskey(z, "Ohne Zähler"), 201)
	for range 2 {
		expect(t, e.passkeyLogin(z, false, nextIP()), 200)
	}

	// the CSRF token of the login page is required
	c, tok, ch = e.loginCeremony()
	for name, o := range map[string]reqOpt{"none": header(csrfHeader, ""), "wrong": header(csrfHeader, "x"+tok)} {
		w := e.postPasskeyLogin(c, tok, k.assertion(ch, testRPID, testOrigin), false, o, nextIP())
		if w.Code != http.StatusForbidden || cookieOf(w, sessionCookie) != nil {
			t.Errorf("csrf %s: %d", name, w.Code)
		}
	}
	saved := e.cookie
	e.cookie = nil
	expect(t, e.do("POST", "/login/passkey", map[string]any{"credential": map[string]any{}}, header(csrfHeader, tok)), http.StatusForbidden)
	e.cookie = saved
}

// Failed passkey logins count against the login limit, shared with the password login.
func TestPasskeyLoginLockout(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.login()
	k := newSoftKey(t)
	expect(t, e.registerPasskey(k, "MacBook"), 201)
	ip := remote("192.0.2.77:1")
	for range loginFailures {
		c, tok, ch := e.loginCeremony()
		expect(t, e.postPasskeyLogin(c, tok, k.assertion(ch, testRPID, "https://evil.example.net"), false, ip), 422)
	}
	w := e.passkeyLogin(k, false, ip)
	expect(t, w, http.StatusTooManyRequests)
	if cookieOf(w, sessionCookie) != nil {
		t.Error("session despite the lockout")
	}
	saved := e.cookie
	e.cookie = nil
	expect(t, e.do("POST", "/api/login", map[string]string{"username": "admin", "password": "start-password-123"}, ip), http.StatusTooManyRequests)
	e.cookie = saved
	// another client is not affected; after the window it works again
	expect(t, e.passkeyLogin(k, false, remote("198.51.100.9:1")), 200)
	e.now = e.now.Add(loginWindow + time.Second)
	expect(t, e.passkeyLogin(k, false, ip), 200)
}

func TestPasskeyName(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.login()
	for _, name := range []string{"", "   ", strings.Repeat("x", 61), "Mac\nBook", "Mac\x00"} {
		w := e.do("POST", "/account/passkeys", map[string]any{"name": name, "credential": map[string]any{}})
		if w.Code != 422 || errorOf(t, w) != msgPasskeyName {
			t.Errorf("name %q: %d %s", name, w.Code, w.Body)
		}
	}
	// 60 characters (not bytes) are fine
	w := e.registerPasskey(newSoftKey(t), strings.Repeat("ä", 60))
	expect(t, w, 201)
	// a broken credential
	w = e.do("POST", "/account/passkeys", map[string]any{"name": "Kaputt", "credential": map[string]any{"id": "x"}})
	if w.Code != 422 || errorOf(t, w) != msgPasskeyInvalid {
		t.Errorf("broken credential: %d %s", w.Code, w.Body)
	}
}

func TestPasskeyRegistrationRejected(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.login()
	k := newSoftKey(t)
	opts := optionsOf(t, e.do("GET", "/account/passkeys/options", nil))
	// wrong origin, then the (consumed) challenge again, then an expired one
	w := e.do("POST", "/account/passkeys", map[string]any{"name": "x", "credential": k.attestation(opts, "https://evil.example.net")})
	if w.Code != 422 || errorOf(t, w) != msgPasskeyInvalid {
		t.Errorf("origin: %d %s", w.Code, w.Body)
	}
	w = e.do("POST", "/account/passkeys", map[string]any{"name": "x", "credential": k.attestation(opts, testOrigin)})
	if w.Code != 422 || errorOf(t, w) != msgPasskeyExpired {
		t.Errorf("reused challenge: %d %s", w.Code, w.Body)
	}
	opts = optionsOf(t, e.do("GET", "/account/passkeys/options", nil))
	e.now = e.now.Add(challengeTTL + time.Second)
	expect(t, e.do("POST", "/account/confirm", map[string]any{"password": "start-password-123"}), 204)
	w = e.do("POST", "/account/passkeys", map[string]any{"name": "x", "credential": k.attestation(opts, testOrigin)})
	if w.Code != 422 || errorOf(t, w) != msgPasskeyExpired {
		t.Errorf("expired challenge: %d %s", w.Code, w.Body)
	}
	// the challenge of another session does not fit
	opts = optionsOf(t, e.do("GET", "/account/passkeys/options", nil))
	saved := e.cookie
	e.cookie = nil
	w = e.do("POST", "/api/login", map[string]string{"username": "admin", "password": "start-password-123"})
	e.cookie = sessionCookieOf(t, w)
	w = e.do("POST", "/account/passkeys", map[string]any{"name": "x", "credential": k.attestation(opts, testOrigin)})
	if w.Code != 422 || errorOf(t, w) != msgPasskeyExpired {
		t.Errorf("other session: %d %s", w.Code, w.Body)
	}
	e.cookie = saved
	if list, _ := e.st.Passkeys(1); len(list) != 0 {
		t.Errorf("stored %v", list)
	}
}

func TestAccountNeedsSessionAndCSRF(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.createUser("admin", "start-password-123")
	for _, p := range passkeyPaths {
		if !strings.HasPrefix(p.path, "/account/") {
			continue
		}
		w := e.do(p.method, p.path, p.body)
		if w.Code != 401 || errorOf(t, w) != msgUnauth {
			t.Errorf("no session: %s %s = %d", p.method, p.path, w.Code)
		}
	}
	// the page goes to the login
	w := e.do("GET", "/account", nil)
	expect(t, w, http.StatusSeeOther)
	if w.Header().Get("Location") != "/login" {
		t.Errorf("Location %q", w.Header().Get("Location"))
	}
	e.login()
	for _, p := range passkeyPaths {
		if !strings.HasPrefix(p.path, "/account/") {
			continue
		}
		w := e.do(p.method, p.path, p.body, noCSRF())
		if w.Code != 403 || errorOf(t, w) != msgCSRF {
			t.Errorf("no CSRF: %s %s = %d", p.method, p.path, w.Code)
		}
		w = e.do(p.method, p.path, p.body, header(csrfHeader, deriveToken(e.cookie.Value, "login")))
		if w.Code != 403 {
			t.Errorf("login token: %s %s = %d", p.method, p.path, w.Code)
		}
	}
	// the page: title, the kit's component, the user menu entry marked current
	w = e.do("GET", "/account", nil)
	expect(t, w, 200)
	body := w.Body.String()
	for _, want := range []string{"<title>Passkeys · PK95 DNS</title>", `x-data="pk95Passkeys"`, "Passkey hinzufügen",
		"Zur Sicherheit: aktuelles Passwort", `href="/account" class=`, `aria-current="page">`, "Passwort ändern"} {
		if !strings.Contains(body, want) {
			t.Errorf("account page without %q", want)
		}
	}
	if w.Header().Get("Content-Security-Policy") != uiCSP {
		t.Error("account page CSP")
	}
	// the menu entry is on every page
	if !strings.Contains(e.do("GET", "/", nil).Body.String(), `href="/account"`) {
		t.Error("no Passkeys entry in the user menu")
	}
}

func TestConfirmRateLimit(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.login()
	for range loginFailures {
		expect(t, e.do("POST", "/account/confirm", map[string]any{"password": "falsch"}), 422)
	}
	w := e.do("POST", "/account/confirm", map[string]any{"password": "start-password-123"})
	expect(t, w, http.StatusTooManyRequests)
	if errorOf(t, w) != msgConfirmTooMany {
		t.Errorf("message %q", errorOf(t, w))
	}
	e.now = e.now.Add(loginWindow + time.Second)
	expect(t, e.do("POST", "/account/confirm", map[string]any{"password": "start-password-123"}), 204)
}

// "Angemeldet bleiben": 30 days with Max-Age; otherwise a browser-session cookie whose server
// side ends after sessionIdle without requests. The same for the form, JSON and passkey login.
func TestRemember(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.createUser("admin", "start-password-123")
	expires := func(c *http.Cookie) (int64, bool) {
		var exp int64
		var remember bool
		if err := e.st.DB.QueryRow(`SELECT expires_at, remember FROM sessions WHERE token_hash = ?`, hashToken(c.Value)).
			Scan(&exp, &remember); err != nil {
			t.Fatal(err)
		}
		return exp, remember
	}
	formLogin := func(remember string) *http.Cookie {
		c, tok := e.loginPage()
		w := e.form("/login", url.Values{"username": {"admin"}, "password": {"start-password-123"}, "remember": {remember}, "csrf_token": {tok}}, withCookie(c))
		expect(t, w, http.StatusSeeOther)
		return sessionCookieOf(t, w)
	}

	// with remember=1
	c := formLogin("1")
	if c.MaxAge != 30*24*3600 {
		t.Errorf("remember cookie %+v", c)
	}
	if exp, rem := expires(c); exp != e.now.Add(rememberTTL).UnixMilli() || !rem {
		t.Errorf("remember session: %d %v", exp, rem)
	}
	// without: no Max-Age, two hours on the server
	plain := formLogin("")
	if plain.MaxAge != 0 || plain.Expires != (time.Time{}) {
		t.Errorf("plain cookie %+v", plain)
	}
	if exp, rem := expires(plain); exp != e.now.Add(sessionIdle).UnixMilli() || rem {
		t.Errorf("plain session: %d %v", exp, rem)
	}

	// the plain session lives on while used, the remembered one has a fixed end
	start := e.now
	for range 3 {
		e.now = e.now.Add(sessionIdle - time.Minute)
		e.cookie = plain
		expect(t, e.do("GET", "/api/me", nil), 200)
	}
	e.cookie = c
	expect(t, e.do("GET", "/api/me", nil), 200)
	if exp, _ := expires(c); exp != start.Add(rememberTTL).UnixMilli() {
		t.Error("remembered session was extended")
	}
	e.now = e.now.Add(sessionIdle + time.Second)
	e.cookie = plain
	expect(t, e.do("GET", "/api/me", nil), 401)
	e.cookie = c
	expect(t, e.do("GET", "/api/me", nil), 200)
	e.now = start.Add(rememberTTL)
	expect(t, e.do("GET", "/api/me", nil), 401)
	e.cookie = nil

	// the JSON login keeps working, with the same choice
	w := e.do("POST", "/api/login", map[string]any{"username": "admin", "password": "start-password-123", "remember": true})
	expect(t, w, 200)
	if sessionCookieOf(t, w).MaxAge != 30*24*3600 {
		t.Error("JSON login with remember")
	}
	w = e.do("POST", "/api/login", map[string]any{"username": "admin", "password": "start-password-123"})
	if sessionCookieOf(t, w).MaxAge != 0 {
		t.Error("JSON login without remember")
	}

	// the passkey login as well
	e.cookie = sessionCookieOf(t, w)
	k := newSoftKey(t)
	expect(t, e.registerPasskey(k, "MacBook"), 201)
	w = e.passkeyLogin(k, true)
	expect(t, w, 200)
	if s := sessionCookieOf(t, w); s.MaxAge != 30*24*3600 {
		t.Errorf("passkey remember cookie %+v", s)
	} else if exp, rem := expires(s); exp != e.now.Add(rememberTTL).UnixMilli() || !rem {
		t.Errorf("passkey remember session %d %v", exp, rem)
	}
	w = e.passkeyLogin(k, false)
	expect(t, w, 200)
	if s := sessionCookieOf(t, w); s.MaxAge != 0 || strings.Contains(setCookieLine(w, sessionCookie), "Max-Age") {
		t.Errorf("passkey cookie %+v", s)
	}
}

func TestLoginPagePasskeyMarkup(t *testing.T) {
	e := newEnv(t, uiURL(testUIURL))
	e.createUser("admin", "start-password-123")
	w := e.do("GET", "/login", nil)
	expect(t, w, 200)
	body := w.Body.String()
	for _, want := range []string{`autocomplete="username"`, `name="remember" value="1"`, "Angemeldet bleiben",
		`x-data="pk95PasskeyLogin"`, "Mit Passkey anmelden", ">oder<"} {
		if !strings.Contains(body, want) {
			t.Errorf("login page without %q", want)
		}
	}
	// The passkey is offered only by the button below the form, not as a suggestion in the user
	// name field (Core v1.38.3): no "webauthn" autocomplete token.
	if strings.Contains(body, "webauthn") {
		t.Error(`login page offers the passkey in the user name field (autocomplete "webauthn")`)
	}
	if strings.Contains(body, `value="1" checked`) {
		t.Error("remember checked by default")
	}
	// after a failed login the choice stays
	c, tok := e.loginPage()
	w = e.form("/login", url.Values{"username": {"admin"}, "password": {"falsch"}, "remember": {"1"}, "csrf_token": {tok}}, withCookie(c))
	expect(t, w, 401)
	if !strings.Contains(w.Body.String(), `value="1" checked`) {
		t.Error("remember not kept")
	}
}

// Under Core nothing changes: no passkey routes, even with PK95_UI_URL set.
func TestCoreModeNoPasskeys(t *testing.T) {
	e := newEnv(t, coreMode(testToken), uiURL(testUIURL))
	if e.api.pk != nil {
		t.Fatal("passkeys in Core mode")
	}
	for _, p := range append(passkeyPaths, struct {
		method, path string
		body         any
	}{"GET", "/account", nil}) {
		for _, o := range []reqOpt{func(*http.Request) {}, bearer(testToken)} {
			w := e.do(p.method, p.path, p.body, o)
			if w.Code < 400 || cookieOf(w, loginCookie) != nil || cookieOf(w, sessionCookie) != nil {
				t.Errorf("%s %s in Core mode: %d", p.method, p.path, w.Code)
			}
		}
	}
	expect(t, e.do("GET", "/account", nil), 404)
	expect(t, e.do("GET", "/login/passkey/options", nil), 404)
}
