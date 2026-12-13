package api

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// "Angemeldet bleiben" must survive a restart (the nightly auto-update restarts the container):
// the session is in the database in the data volume, stored only as the SHA-256 of the cookie.
func TestRememberedSessionSurvivesRestart(t *testing.T) {
	e := newEnv(t)
	e.createUser("admin", "start-password-123")
	w := e.do("POST", "/api/login", map[string]any{"username": "admin", "password": "start-password-123", "remember": true})
	expect(t, w, 200)
	c := sessionCookieOf(t, w)
	if c.MaxAge != int((30 * 24 * time.Hour).Seconds()) {
		t.Fatalf("remember cookie Max-Age = %d", c.MaxAge)
	}
	e.cookie = c
	expect(t, e.do("GET", "/api/me", nil), 200)

	e.restart()
	e.now = e.now.Add(12 * time.Hour) // the next night
	expect(t, e.do("GET", "/api/me", nil), 200)
	w = e.do("GET", "/", nil)
	if w.Code != 200 {
		t.Fatalf("page after restart: %d (want 200, not the login page)", w.Code)
	}

	// The files in the data volume hold the hash, never the cookie value.
	if err := e.st.Close(); err != nil { // checkpoints the WAL into the database file
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(e.dir, "pk95dns.db*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("database files: %v %v", files, err)
	}
	var all []byte
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, data...)
		if st, err := os.Stat(f); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v %v, want 0600", filepath.Base(f), st.Mode().Perm(), err)
		}
	}
	if bytes.Contains(all, []byte(c.Value)) {
		t.Error("the cookie value is stored in the database")
	}
	if !bytes.Contains(all, []byte(hashToken(c.Value))) {
		t.Error("the SHA-256 of the cookie is not in the database")
	}
	e.restart() // reopen for the cleanup
}

// Expired remembered sessions end after 30 days, across a restart too, and are cleaned up.
func TestRememberedSessionExpiresAfterRestart(t *testing.T) {
	e := newEnv(t)
	e.createUser("admin", "start-password-123")
	w := e.do("POST", "/api/login", map[string]any{"username": "admin", "password": "start-password-123", "remember": true})
	expect(t, w, 200)
	e.cookie = sessionCookieOf(t, w)

	e.restart()
	e.now = e.now.Add(30*24*time.Hour + time.Minute)
	expect(t, e.do("GET", "/api/me", nil), 401)

	if err := e.st.PruneSessions(e.now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.st.DB.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil || n != 0 {
		t.Errorf("sessions after prune: %d %v", n, err)
	}
}
