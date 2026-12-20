package model

import "time"

// UserSMBCredential stores a user's envelope-encrypted SMB credential record
// (migration 00152). Secret envelope fields are excluded from JSON encoding.
type UserSMBCredential struct {
	UserID               int64      `json:"user_id"`
	SMBUsername          string     `json:"smb_username"`
	EncryptedDEK         string     `json:"-"`
	DEKKeyID             string     `json:"dek_key_id"`
	Ciphertext           string     `json:"-"`
	Nonce                string     `json:"-"`
	FallbackToLogin      bool       `json:"fallback_to_login"`
	CredentialGeneration int64      `json:"credential_generation"`
	LastVerifiedAt       *time.Time `json:"last_verified_at,omitempty"`
	UpdatedAt            time.Time  `json:"updated_at"`
}
