package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"pk95dns/internal/store"
)

// Passkeys of the standalone interface (PK95 UI kit README → Passkeys, docs/api.md →
// Passkeys): sign-in on the login page and a list on /account. They are bound to the HTTPS
// address of the interface (PK95_UI_URL); without it every passkey path answers 404 with the
// reason. Challenges are kept in memory per login cookie or session, single-use, for
// challengeTTL. Keys, challenges and credentials are never logged.

const (
	passkeyRPName  = "PK95 DNS"
	challengeTTL   = 5 * time.Minute
	confirmTTL     = 15 * time.Minute
	passkeyTimeout = 2 * time.Minute // what the browser shows its dialog for (as Core)
	maxPasskeyName = 60

	// maxChallengesPerKey: open ceremonies per login page or session (several tabs, the
	// suggestion in the user name field next to the button).
	maxChallengesPerKey = 8
	// maxChallengeKeys bounds the memory of the unauthenticated login options.
	maxChallengeKeys = 10000

	msgPasskeysUnset   = "Passkeys sind hier nicht eingerichtet: Die App braucht dafür ihre Adresse mit HTTPS (PK95_UI_URL)."
	msgPasskeysHTTP    = "Passkeys brauchen eine Adresse mit HTTPS. PK95_UI_URL beginnt mit http://, das geht nur für localhost."
	msgPasskeysIP      = "Passkeys brauchen einen Domainnamen. PK95_UI_URL enthält eine IP-Adresse."
	msgPasskeysBadURL  = "Passkeys sind hier nicht eingerichtet: PK95_UI_URL ist keine gültige Adresse wie https://dns.example.com."
	msgPasskeyUnknown  = "Dieser Passkey gilt hier nicht (mehr). Melde dich mit deinem Passwort an und lege ihn neu an."
	msgPasskeyFailed   = "Die Anmeldung mit dem Passkey hat nicht geklappt. Bitte versuche es noch einmal."
	msgPasskeyCounter  = "Dieser Passkey wurde abgelehnt: Sein Zähler ist nicht gestiegen, er wurde vielleicht kopiert. Lege ihn neu an."
	msgPasskeyExpired  = "Die Anfrage ist abgelaufen. Bitte versuche es noch einmal."
	msgPasskeyInvalid  = "Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal."
	msgPasskeyExists   = "Diesen Passkey gibt es hier schon."
	msgPasskeyName     = "Der Name braucht 1 bis 60 Zeichen."
	msgConfirmFirst    = "Bitte bestätige zuerst dein Passwort."
	msgWrongPassword   = "Das Passwort ist falsch."
	msgConfirmTooMany  = "Zu viele Versuche. Bitte in 15 Minuten erneut versuchen."
	msgLoginTooMany    = "Zu viele fehlgeschlagene Anmeldungen. Bitte in 15 Minuten erneut versuchen."
	challengeKeyLogin  = "login:"
	challengeKeyCreate = "create:"
)

// passkeys is the relying party of the interface; wa is nil when passkeys are off.
type passkeys struct {
	wa         *webauthn.WebAuthn
	off        string // why they are off: the error of every passkey path
	origin     string
	challenges *challengeStore
}

// relyingParty derives the relying party from PK95_UI_URL: id = host, origin = scheme, host
// and a non-default port. HTTPS only, except http://localhost (and *.localhost) for
// development, which browsers treat as a secure context too. An IP address can not be a
// relying party id. msg is the reason when the address is unusable.
func relyingParty(raw string) (rpID, origin, msg string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", msgPasskeysUnset
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Hostname() == "" {
		return "", "", msgPasskeysBadURL
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if net.ParseIP(host) != nil {
		return "", "", msgPasskeysIP
	}
	switch scheme {
	case "https":
	case "http":
		if host != "localhost" && !strings.HasSuffix(host, ".localhost") {
			return "", "", msgPasskeysHTTP
		}
	default:
		return "", "", msgPasskeysBadURL
	}
	if protocol.ValidateRPID(host) != nil {
		return "", "", msgPasskeysBadURL
	}
	origin = scheme + "://" + host
	if port != "" && !(scheme == "https" && port == "443") && !(scheme == "http" && port == "80") {
		origin += ":" + port
	}
	return host, origin, ""
}

func newPasskeys(rawURL string) *passkeys {
	p := &passkeys{challenges: newChallengeStore()}
	rpID, origin, msg := relyingParty(rawURL)
	if msg != "" {
		p.off = msg
		return p
	}
	timeouts := webauthn.TimeoutConfig{Timeout: passkeyTimeout, TimeoutUVD: passkeyTimeout}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  rpID,
		RPDisplayName:         passkeyRPName,
		RPOrigins:             []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationPreferred,
		},
		// The server enforces challengeTTL itself (with the API's clock).
		Timeouts: webauthn.TimeoutsConfig{Login: timeouts, Registration: timeouts},
	})
	if err != nil {
		slog.Warn("api: passkeys are off", "error", err)
		p.off = msgPasskeysBadURL
		return p
	}
	p.wa, p.origin = wa, origin
	return p
}

// --- Challenges -----------------------------------------------------------------

type pendingCeremony struct {
	data    webauthn.SessionData
	expires time.Time
}

// challengeStore keeps the open ceremonies per key (login cookie or session), each usable once.
type challengeStore struct {
	mu sync.Mutex
	m  map[string][]pendingCeremony
}

func newChallengeStore() *challengeStore {
	return &challengeStore{m: map[string][]pendingCeremony{}}
}

// live drops the expired ceremonies of key. Called with mu held.
func (c *challengeStore) live(key string, now time.Time) []pendingCeremony {
	list := c.m[key][:0:0]
	for _, p := range c.m[key] {
		if now.Before(p.expires) {
			list = append(list, p)
		}
	}
	if len(list) == 0 {
		delete(c.m, key)
		return nil
	}
	c.m[key] = list
	return list
}

func (c *challengeStore) put(key string, d webauthn.SessionData, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := c.live(key, now)
	if list == nil && len(c.m) >= maxChallengeKeys {
		for k := range c.m {
			c.live(k, now)
		}
		// Still full: give up the key whose newest ceremony is oldest.
		if len(c.m) >= maxChallengeKeys {
			var oldest string
			var at time.Time
			for k, l := range c.m {
				if e := l[len(l)-1].expires; oldest == "" || e.Before(at) {
					oldest, at = k, e
				}
			}
			delete(c.m, oldest)
		}
	}
	list = append(list, pendingCeremony{data: d, expires: now.Add(challengeTTL)})
	if len(list) > maxChallengesPerKey {
		list = list[len(list)-maxChallengesPerKey:]
	}
	c.m[key] = list
}

// take removes and returns the open ceremony of key with this challenge (single use); false
// when there is none or it expired.
func (c *challengeStore) take(key, challenge string, now time.Time) (webauthn.SessionData, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := c.live(key, now)
	for i, p := range list {
		if challenge != "" && tokenEqual(p.data.Challenge, challenge) {
			rest := append(list[:i:i], list[i+1:]...)
			if len(rest) == 0 {
				delete(c.m, key)
			} else {
				c.m[key] = rest
			}
			return p.data, true
		}
	}
	return webauthn.SessionData{}, false
}

// --- The user as WebAuthn sees it ----------------------------------------------

type passkeyUser struct {
	user   store.User
	handle []byte
	creds  []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u *passkeyUser) WebAuthnName() string                       { return u.user.Username }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.user.Username }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func credentialOf(p store.Passkey) webauthn.Credential {
	transports := make([]protocol.AuthenticatorTransport, len(p.Transports))
	for i, t := range p.Transports {
		transports[i] = protocol.AuthenticatorTransport(t)
	}
	return webauthn.Credential{
		ID:                p.CredentialID,
		PublicKey:         p.PublicKey,
		AttestationType:   p.AttestationType,
		AttestationFormat: p.AttestationFormat,
		Transport:         transports,
		Flags:             webauthn.CredentialFlags{UserPresent: true, BackupEligible: p.BackupEligible, BackupState: p.BackupState},
		Authenticator:     webauthn.Authenticator{AAGUID: p.AAGUID, SignCount: p.SignCount},
	}
}

// passkeyUserOf loads the user handle (created on first use) and the passkeys of u.
func (a *API) passkeyUserOf(u store.User) (*passkeyUser, []store.Passkey, error) {
	handle, err := a.d.Store.PasskeyHandle(u.ID)
	if err != nil {
		return nil, nil, err
	}
	list, err := a.d.Store.Passkeys(u.ID)
	if err != nil {
		return nil, nil, err
	}
	pu := &passkeyUser{user: u, handle: handle}
	for _, p := range list {
		pu.creds = append(pu.creds, credentialOf(p))
	}
	return pu, list, nil
}

// authenticatorName is the name of the passkey provider of an AAGUID, "" when unknown.
func authenticatorName(aaguid []byte) string {
	id, err := uuid.FromBytes(aaguid)
	if err != nil || id == uuid.Nil {
		return ""
	}
	return aaguidNames[id.String()]
}

type passkeyJSON struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Authenticator string `json:"authenticator"`
	CreatedAt     int64  `json:"created_at"`   // unix seconds
	LastUsedAt    int64  `json:"last_used_at"` // unix seconds, 0 = never used
}

func passkeyOut(p store.Passkey) passkeyJSON {
	return passkeyJSON{ID: p.ID, Name: p.Name, Authenticator: authenticatorName(p.AAGUID),
		CreatedAt: p.CreatedAt / 1000, LastUsedAt: p.LastUsedAt / 1000}
}

// passkeysOn answers 404 with the reason when passkeys are off.
func (a *API) passkeysOn(w http.ResponseWriter) bool {
	if a.pk.wa == nil {
		writeError(w, http.StatusNotFound, a.pk.off)
		return false
	}
	return true
}

// --- Sign-in --------------------------------------------------------------------

// loginOptions is PublicKeyCredentialRequestOptionsJSON with an explicit, empty
// allowCredentials (discoverable credentials: the browser offers what it has).
type loginOptions struct {
	protocol.PublicKeyCredentialRequestOptions
	AllowCredentials []protocol.CredentialDescriptor `json:"allowCredentials"`
}

// handlePasskeyLoginOptions: GET /login/passkey/options.
func (a *API) handlePasskeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	if !a.passkeysOn(w) {
		return
	}
	secret, err := a.ensureLoginSecret(w, r)
	if err != nil {
		internalError(w, r, err)
		return
	}
	assertion, sd, err := a.pk.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		internalError(w, r, err)
		return
	}
	a.pk.challenges.put(challengeKeyLogin+hashToken(secret), *sd, a.d.Now())
	writeJSON(w, http.StatusOK, map[string]any{"options": loginOptions{
		PublicKeyCredentialRequestOptions: assertion.Response, AllowCredentials: []protocol.CredentialDescriptor{}}})
}

// handlePasskeyLogin: POST /login/passkey {credential, remember} with the CSRF token of the
// login page. Every refused answer counts as a failed login of the client.
func (a *API) handlePasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if !a.passkeysOn(w) {
		return
	}
	if !validLoginCSRF(r) {
		writeError(w, http.StatusForbidden, msgLoginStale)
		return
	}
	key := loginKey(a.clientIP(r))
	now := a.d.Now()
	if a.limiter.blocked(key, now) {
		writeError(w, http.StatusTooManyRequests, msgLoginTooMany)
		return
	}
	var body struct {
		Credential json.RawMessage `json:"credential"`
		Remember   bool            `json:"remember"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !a.limiter.reserve(key, now) {
		writeError(w, http.StatusTooManyRequests, msgLoginTooMany)
		return
	}
	p, u, status, msg, err := a.checkPasskeyLogin(loginSecret(r), body.Credential, now)
	if err != nil {
		a.limiter.release(key, now)
		internalError(w, r, err)
		return
	}
	if status != http.StatusOK {
		writeError(w, status, msg) // the reserved attempt stays counted
		return
	}
	a.limiter.reset(key)
	if err := a.d.Store.UsePasskey(p.ID, p.SignCount, p.BackupState, now.UnixMilli()); err != nil {
		internalError(w, r, err)
		return
	}
	if err := a.startSession(w, r, u, body.Remember, false); err != nil {
		internalError(w, r, err)
		return
	}
	clearLoginCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/"})
}

// checkPasskeyLogin verifies an assertion (origin, rp id, challenge, signature, signature
// counter) against the open ceremonies of the login cookie secret. It returns the passkey
// with its new counter and backup state and its user, or a status (422) and message; err is
// an internal error.
func (a *API) checkPasskeyLogin(secret string, raw json.RawMessage, now time.Time) (store.Passkey, store.User, int, string, error) {
	var none store.Passkey
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return none, store.User{}, http.StatusUnprocessableEntity, msgPasskeyFailed, nil
	}
	sd, ok := a.pk.challenges.take(challengeKeyLogin+hashToken(secret), parsed.Response.CollectedClientData.Challenge, now)
	if secret == "" || !ok {
		return none, store.User{}, http.StatusUnprocessableEntity, msgPasskeyExpired, nil
	}
	var (
		found    store.Passkey
		unknown  bool
		internal error
	)
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		p, err := a.d.Store.PasskeyByCredentialID(rawID)
		if err == nil {
			var u store.User
			if u, err = a.d.Store.UserByPasskeyHandle(userHandle); err == nil && u.ID != p.UserID {
				err = store.ErrNotFound
			}
			if err == nil {
				var pu *passkeyUser
				if pu, _, err = a.passkeyUserOf(u); err == nil {
					found = p
					return pu, nil
				}
			}
		}
		if errors.Is(err, store.ErrNotFound) {
			unknown = true
		} else {
			internal = err
		}
		return nil, err
	}
	wu, cred, err := a.pk.wa.ValidatePasskeyLogin(handler, sd, parsed)
	switch {
	case internal != nil:
		return none, store.User{}, 0, "", internal
	case unknown:
		return none, store.User{}, http.StatusUnprocessableEntity, msgPasskeyUnknown, nil
	case err != nil:
		slog.Info("api: passkey sign-in refused", "reason", protocolReason(err))
		return none, store.User{}, http.StatusUnprocessableEntity, msgPasskeyFailed, nil
	case cred.Authenticator.CloneWarning:
		slog.Warn("api: passkey sign-in refused: the signature counter did not increase", "passkey", found.ID)
		return none, store.User{}, http.StatusUnprocessableEntity, msgPasskeyCounter, nil
	}
	found.SignCount = cred.Authenticator.SignCount
	found.BackupState = cred.Flags.BackupState
	return found, wu.(*passkeyUser).user, http.StatusOK, "", nil
}

// protocolReason is the fixed description of a WebAuthn error, without the values it may
// carry (challenges, ids): safe to log.
func protocolReason(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		return pe.Type + ": " + pe.Details
	}
	return "invalid"
}

// --- /account -------------------------------------------------------------------

// account wraps the JSON routes of /account: passkeys on (404), a session (401) and its CSRF
// token (403).
func (a *API) account(h func(http.ResponseWriter, *http.Request, session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// In the demo the list answers (empty) whether or not PK95_UI_URL is set; the
		// other paths are locked (readOnlyDemo, lockSession).
		if !a.d.Demo && !a.passkeysOn(w) {
			return
		}
		s, ok := a.sessionFromCookie(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, msgUnauth)
			return
		}
		if !validCSRF(r, s) {
			writeError(w, http.StatusForbidden, msgCSRF)
			return
		}
		h(w, r, s)
	}
}

// confirmed: the password of the session was checked within confirmTTL (a password login or
// POST /account/confirm); otherwise 423, and the page asks for the password.
func (a *API) confirmed(w http.ResponseWriter, s session) bool {
	at := s.stored.ConfirmedAt
	if at > 0 && a.d.Now().UnixMilli()-at <= confirmTTL.Milliseconds() {
		return true
	}
	writeError(w, http.StatusLocked, msgConfirmFirst)
	return false
}

// handlePasskeyList: GET /account/passkeys.
func (a *API) handlePasskeyList(w http.ResponseWriter, r *http.Request, s session) {
	if a.d.Demo {
		writeJSON(w, http.StatusOK, []passkeyJSON{}) // no passkeys in the demo
		return
	}
	list, err := a.d.Store.Passkeys(s.user.ID)
	if err != nil {
		internalError(w, r, err)
		return
	}
	out := make([]passkeyJSON, 0, len(list))
	for _, p := range list {
		out = append(out, passkeyOut(p))
	}
	writeJSON(w, http.StatusOK, out)
}

// handlePasskeyCreateOptions: GET /account/passkeys/options.
func (a *API) handlePasskeyCreateOptions(w http.ResponseWriter, r *http.Request, s session) {
	if !a.confirmed(w, s) {
		return
	}
	pu, _, err := a.passkeyUserOf(s.user)
	if err != nil {
		internalError(w, r, err)
		return
	}
	creation, sd, err := a.pk.wa.BeginRegistration(pu,
		webauthn.WithExclusions(webauthn.Credentials(pu.creds).CredentialDescriptors()),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation))
	if err != nil {
		internalError(w, r, err)
		return
	}
	a.pk.challenges.put(challengeKeyCreate+s.tokenHash, *sd, a.d.Now())
	writeJSON(w, http.StatusOK, map[string]any{"options": creation.Response})
}

// validPasskeyName: 1 to 60 characters after trimming, no control characters.
func validPasskeyName(name string) bool {
	n := utf8.RuneCountInString(name)
	return n >= 1 && n <= maxPasskeyName && strings.IndexFunc(name, unicode.IsControl) < 0
}

// handlePasskeyCreate: POST /account/passkeys {name, credential}.
func (a *API) handlePasskeyCreate(w http.ResponseWriter, r *http.Request, s session) {
	if !a.confirmed(w, s) {
		return
	}
	var body struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if !decode(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if !validPasskeyName(name) {
		writeError(w, http.StatusUnprocessableEntity, msgPasskeyName)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body.Credential)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, msgPasskeyInvalid)
		return
	}
	now := a.d.Now()
	sd, ok := a.pk.challenges.take(challengeKeyCreate+s.tokenHash, parsed.Response.CollectedClientData.Challenge, now)
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, msgPasskeyExpired)
		return
	}
	pu, _, err := a.passkeyUserOf(s.user)
	if err != nil {
		internalError(w, r, err)
		return
	}
	cred, err := a.pk.wa.CreateCredential(pu, sd, parsed)
	if err != nil {
		slog.Info("api: passkey refused", "reason", protocolReason(err))
		writeError(w, http.StatusUnprocessableEntity, msgPasskeyInvalid)
		return
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	p, err := a.d.Store.CreatePasskey(store.Passkey{
		UserID: s.user.ID, CredentialID: cred.ID, PublicKey: cred.PublicKey, SignCount: cred.Authenticator.SignCount,
		Transports: transports, AAGUID: cred.Authenticator.AAGUID,
		BackupEligible: cred.Flags.BackupEligible, BackupState: cred.Flags.BackupState,
		AttestationType: cred.AttestationType, AttestationFormat: cred.AttestationFormat,
		Name: name, CreatedAt: now.UnixMilli(),
	})
	if errors.Is(err, store.ErrDuplicate) {
		writeError(w, http.StatusUnprocessableEntity, msgPasskeyExists)
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, passkeyOut(p))
}

// handlePasskeyDelete: DELETE /account/passkeys/{id}.
func (a *API) handlePasskeyDelete(w http.ResponseWriter, r *http.Request, s session) {
	if !a.confirmed(w, s) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, msgNotFound)
		return
	}
	switch err := a.d.Store.DeletePasskey(s.user.ID, id); {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, msgNotFound)
	case err != nil:
		internalError(w, r, err)
	default:
		writeNoContent(w)
	}
}

// handleConfirm: POST /account/confirm {password}. Limited like the login, per user.
func (a *API) handleConfirm(w http.ResponseWriter, r *http.Request, s session) {
	var body struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	key := "confirm:" + strconv.FormatInt(s.user.ID, 10)
	now := a.d.Now()
	if !a.limiter.reserve(key, now) {
		writeError(w, http.StatusTooManyRequests, msgConfirmTooMany)
		return
	}
	select {
	case loginSlots <- struct{}{}:
	case <-r.Context().Done():
		a.limiter.release(key, now)
		return
	}
	ok := len(body.Password) <= maxPasswordLen &&
		bcrypt.CompareHashAndPassword([]byte(s.user.PasswordHash), []byte(body.Password)) == nil
	<-loginSlots
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, msgWrongPassword)
		return
	}
	a.limiter.reset(key)
	if err := a.d.Store.ConfirmSession(s.tokenHash, now.UnixMilli()); err != nil {
		internalError(w, r, err)
		return
	}
	writeNoContent(w)
}
