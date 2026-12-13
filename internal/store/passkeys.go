package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
)

// Passkey is a WebAuthn credential of a user of the standalone web UI (docs/api.md →
// Passkeys). Times are unix ms.
type Passkey struct {
	ID                int64
	UserID            int64
	CredentialID      []byte
	PublicKey         []byte // COSE key
	SignCount         uint32
	Transports        []string
	AAGUID            []byte
	BackupEligible    bool
	BackupState       bool
	AttestationType   string
	AttestationFormat string
	Name              string
	CreatedAt         int64
	LastUsedAt        int64 // 0 = never used
}

// passkeyHandleLen is the length of the random WebAuthn user handle (at most 64 bytes).
const passkeyHandleLen = 32

// PasskeyHandle returns the WebAuthn user handle of a user, creating a random one on first
// use. It never changes afterwards (the passkeys of the user carry it). ErrNotFound.
func (s *Store) PasskeyHandle(userID int64) ([]byte, error) {
	var h []byte
	err := s.DB.QueryRow(`SELECT passkey_handle FROM users WHERE id = ?`, userID).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil || len(h) > 0 {
		return h, err
	}
	h = make([]byte, passkeyHandleLen)
	if _, err := rand.Read(h); err != nil {
		return nil, err
	}
	// Only when still empty: a parallel request may have set one first; read it back.
	if _, err := s.DB.Exec(`UPDATE users SET passkey_handle = ? WHERE id = ? AND passkey_handle IS NULL`, h, userID); err != nil {
		return nil, err
	}
	err = s.DB.QueryRow(`SELECT passkey_handle FROM users WHERE id = ?`, userID).Scan(&h)
	return h, err
}

// UserByPasskeyHandle returns the user with this WebAuthn user handle, or ErrNotFound.
func (s *Store) UserByPasskeyHandle(handle []byte) (User, error) {
	if len(handle) == 0 {
		return User{}, ErrNotFound
	}
	var u User
	err := s.DB.QueryRow(`SELECT id, username, password_hash FROM users WHERE passkey_handle = ?`, handle).
		Scan(&u.ID, &u.Username, &u.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

const passkeyCols = `id, user_id, credential_id, public_key, sign_count, transports, aaguid, backup_eligible,
	backup_state, attestation_type, attestation_format, name, created_at, last_used_at`

func scanPasskey(sc scanner) (Passkey, error) {
	var p Passkey
	var transports string
	err := sc.Scan(&p.ID, &p.UserID, &p.CredentialID, &p.PublicKey, &p.SignCount, &transports, &p.AAGUID,
		&p.BackupEligible, &p.BackupState, &p.AttestationType, &p.AttestationFormat, &p.Name, &p.CreatedAt, &p.LastUsedAt)
	if err != nil {
		return Passkey{}, err
	}
	if err := json.Unmarshal([]byte(transports), &p.Transports); err != nil {
		return Passkey{}, err
	}
	return p, nil
}

// Passkeys returns the passkeys of a user, newest first.
func (s *Store) Passkeys(userID int64) ([]Passkey, error) {
	rows, err := s.DB.Query(`SELECT `+passkeyCols+` FROM passkeys WHERE user_id = ? ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Passkey{}
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PasskeyByCredentialID returns the passkey with this credential id, or ErrNotFound.
func (s *Store) PasskeyByCredentialID(credentialID []byte) (Passkey, error) {
	p, err := scanPasskey(s.DB.QueryRow(`SELECT `+passkeyCols+` FROM passkeys WHERE credential_id = ?`, credentialID))
	if errors.Is(err, sql.ErrNoRows) {
		return Passkey{}, ErrNotFound
	}
	return p, err
}

// CreatePasskey stores a passkey (CreatedAt: now when 0). ErrDuplicate for a known credential id.
func (s *Store) CreatePasskey(p Passkey) (Passkey, error) {
	if p.CreatedAt == 0 {
		p.CreatedAt = nowMS()
	}
	if p.Transports == nil {
		p.Transports = []string{}
	}
	transports, err := json.Marshal(p.Transports)
	if err != nil {
		return Passkey{}, err
	}
	res, err := s.DB.Exec(`INSERT INTO passkeys (user_id, credential_id, public_key, sign_count, transports, aaguid,
		backup_eligible, backup_state, attestation_type, attestation_format, name, created_at, last_used_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.UserID, p.CredentialID, p.PublicKey, p.SignCount, string(transports), nonNilBytes(p.AAGUID),
		boolInt(p.BackupEligible), boolInt(p.BackupState), p.AttestationType, p.AttestationFormat, p.Name,
		p.CreatedAt, p.LastUsedAt)
	if err != nil {
		return Passkey{}, mapErr(err)
	}
	if p.ID, err = res.LastInsertId(); err != nil {
		return Passkey{}, err
	}
	return p, nil
}

// UsePasskey records a sign-in with a passkey: the new signature counter, the backup state
// and the time. ErrNotFound.
func (s *Store) UsePasskey(id int64, signCount uint32, backupState bool, at int64) error {
	return affected(s.DB.Exec(`UPDATE passkeys SET sign_count = ?, backup_state = ?, last_used_at = ? WHERE id = ?`,
		signCount, boolInt(backupState), at, id))
}

// DeletePasskey removes a passkey of a user. ErrNotFound.
func (s *Store) DeletePasskey(userID, id int64) error {
	return affected(s.DB.Exec(`DELETE FROM passkeys WHERE id = ? AND user_id = ?`, id, userID))
}

func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}
