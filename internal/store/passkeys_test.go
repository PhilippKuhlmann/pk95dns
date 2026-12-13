package store

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// A v5 database (version 1.5) moves to v6: users and sessions stay, sessions are neither
// remembered nor confirmed, there are no passkeys yet.
func TestMigrateV6(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v5.db")
	all := migrations
	migrations = all[:5]
	s, err := Open(path)
	migrations = all
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO users (username, password_hash) VALUES ('admin', 'h')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ('t', 1, 5000)`); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v := userVersion(t, s); v != 6 {
		t.Fatalf("user_version = %d", v)
	}
	u, sess, err := s.SessionUser("t", 1000)
	if err != nil || u.Username != "admin" || sess.ExpiresAt != 5000 || sess.Remember || sess.ConfirmedAt != 0 {
		t.Fatalf("old session: %+v %+v %v", u, sess, err)
	}
	if list, err := s.Passkeys(u.ID); err != nil || len(list) != 0 {
		t.Fatalf("passkeys %v %v", list, err)
	}
}

func TestSessionFields(t *testing.T) {
	s := openTest(t)
	u, _ := s.CreateUser("admin", "h")
	if err := s.CreateSession(Session{TokenHash: "a", UserID: u.ID, ExpiresAt: 1000, Remember: true, ConfirmedAt: 10}); err != nil {
		t.Fatal(err)
	}
	_, sess, err := s.SessionUser("a", 0)
	if err != nil || !sess.Remember || sess.ConfirmedAt != 10 || sess.ExpiresAt != 1000 || sess.UserID != u.ID {
		t.Fatalf("session %+v %v", sess, err)
	}
	if err := s.ConfirmSession("a", 20); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmSession("x", 20); !errors.Is(err, ErrNotFound) {
		t.Fatalf("confirm missing: %v", err)
	}
	// extending never shortens
	if err := s.ExtendSession("a", 500); err != nil {
		t.Fatal(err)
	}
	if _, sess, _ = s.SessionUser("a", 0); sess.ExpiresAt != 1000 || sess.ConfirmedAt != 20 {
		t.Fatalf("after shorter extend %+v", sess)
	}
	if err := s.ExtendSession("a", 2000); err != nil {
		t.Fatal(err)
	}
	if _, sess, _ = s.SessionUser("a", 1500); sess.ExpiresAt != 2000 {
		t.Fatalf("after extend %+v", sess)
	}
	if got, err := s.UserByID(u.ID); err != nil || got != u {
		t.Fatalf("UserByID %+v %v", got, err)
	}
	if _, err := s.UserByID(99); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UserByID missing: %v", err)
	}
}

func TestPasskeyStore(t *testing.T) {
	s := openTest(t)
	fixedClock(t, time.UnixMilli(1765000000000))
	u, _ := s.CreateUser("admin", "h")
	other, _ := s.CreateUser("zweiter", "h")

	// the user handle: random, 32 bytes, created once
	h1, err := s.PasskeyHandle(u.ID)
	if err != nil || len(h1) != 32 {
		t.Fatalf("handle %x %v", h1, err)
	}
	if h2, _ := s.PasskeyHandle(u.ID); !bytes.Equal(h1, h2) {
		t.Fatal("handle changed")
	}
	if h3, _ := s.PasskeyHandle(other.ID); bytes.Equal(h1, h3) {
		t.Fatal("two users with one handle")
	}
	if _, err := s.PasskeyHandle(99); !errors.Is(err, ErrNotFound) {
		t.Fatalf("handle of missing user: %v", err)
	}
	if got, err := s.UserByPasskeyHandle(h1); err != nil || got.ID != u.ID {
		t.Fatalf("UserByPasskeyHandle %+v %v", got, err)
	}
	for _, h := range [][]byte{nil, []byte("nope")} {
		if _, err := s.UserByPasskeyHandle(h); !errors.Is(err, ErrNotFound) {
			t.Fatalf("UserByPasskeyHandle(%q): %v", h, err)
		}
	}

	a, err := s.CreatePasskey(Passkey{UserID: u.ID, CredentialID: []byte{1, 2}, PublicKey: []byte{9}, Name: "MacBook",
		Transports: []string{"internal"}, AAGUID: bytes.Repeat([]byte{7}, 16), BackupEligible: true, AttestationType: "none"})
	if err != nil || a.ID == 0 || a.CreatedAt != 1765000000000 {
		t.Fatalf("create %+v %v", a, err)
	}
	b, err := s.CreatePasskey(Passkey{UserID: u.ID, CredentialID: []byte{3}, PublicKey: []byte{9}, Name: "Telefon", CreatedAt: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePasskey(Passkey{UserID: other.ID, CredentialID: []byte{1, 2}, PublicKey: []byte{9}, Name: "x"}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate credential id: %v", err)
	}
	list, err := s.Passkeys(u.ID)
	if err != nil || len(list) != 2 || list[0].ID != b.ID || list[1].Name != "MacBook" ||
		list[1].Transports[0] != "internal" || len(list[1].AAGUID) != 16 || !list[1].BackupEligible ||
		list[0].Transports == nil || len(list[0].AAGUID) != 0 {
		t.Fatalf("list %+v %v", list, err)
	}

	if err := s.UsePasskey(a.ID, 7, true, 123); err != nil {
		t.Fatal(err)
	}
	got, err := s.PasskeyByCredentialID([]byte{1, 2})
	if err != nil || got.SignCount != 7 || !got.BackupState || got.LastUsedAt != 123 || got.UserID != u.ID {
		t.Fatalf("after use %+v %v", got, err)
	}
	if err := s.UsePasskey(99, 1, false, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("use missing: %v", err)
	}
	if _, err := s.PasskeyByCredentialID([]byte{8}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing credential: %v", err)
	}

	// only the owner removes; removing the user removes the passkeys
	if err := s.DeletePasskey(other.ID, a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete by other user: %v", err)
	}
	if err := s.DeletePasskey(u.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`DELETE FROM users WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	s.DB.QueryRow(`SELECT COUNT(*) FROM passkeys`).Scan(&n)
	if n != 0 {
		t.Fatalf("passkeys left: %d", n)
	}
}
