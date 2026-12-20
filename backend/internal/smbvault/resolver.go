package smbvault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/brf-tech/filex/backend/internal/auth"
	"github.com/brf-tech/filex/backend/internal/db"
	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/secretbox"
	"github.com/brf-tech/filex/backend/internal/storage/drivers/smb"
)

// ErrVaultRequired indicates that no usable per-user SMB credential exists in
// the vault or eligible local/LDAP session-RAM cache (for example, OIDC/SSO
// users without a vault entry). Callers MUST fail explicitly and never fall
// back to a static admin/service account.
var ErrVaultRequired = errors.New("smbvault: vault_required")

// ResolvedCred holds the decrypted per-user SMB credential for one operation.
// Call Zeroize() immediately after dialing the SMB session.
type ResolvedCred struct {
	UserID     int64
	Username   string
	Password   []byte
	Generation int64
	Source     string // "vault" | "session_ram"
}

// Zeroize overwrites the decrypted password bytes in memory.
func (c *ResolvedCred) Zeroize() {
	if c == nil {
		return
	}
	clear(c.Password)
	c.Password = nil
}

// AAD builds the additional authenticated data binding a vault envelope to its
// owning user row so ciphertexts cannot be swapped across users.
func AAD(userID int64) []byte {
	return []byte(fmt.Sprintf("user_smb_credentials:%d", userID))
}

// Resolver resolves per-user SMB credentials in strict priority order:
//  1. Envelope-encrypted vault record in user_smb_credentials.
//  2. Volatile encrypted session-RAM cache (strictly for local/LDAP sessions).
//  3. Explicit ErrVaultRequired hard error (never falls back to static creds).
type Resolver struct {
	Store    db.Store
	KeyRing  *secretbox.KeyRing
	Sessions *SessionCache
}

// NewResolver constructs an SMB credential resolver.
func NewResolver(store db.Store, ring *secretbox.KeyRing, sessions *SessionCache) *Resolver {
	return &Resolver{Store: store, KeyRing: ring, Sessions: sessions}
}

// ResolveSMBCredential implements smb.CredentialResolver.
func (r *Resolver) ResolveSMBCredential(ctx context.Context) (*smb.ResolvedCredential, error) {
	c, err := r.ResolveFromContext(ctx)
	if err != nil {
		return nil, err
	}
	return &smb.ResolvedCredential{
		UserID:     c.UserID,
		Username:   c.Username,
		Password:   c.Password,
		Generation: c.Generation,
	}, nil
}

// ResolveFromContext resolves credentials using the authenticated user and
// session token attached to ctx by auth middleware.
func (r *Resolver) ResolveFromContext(ctx context.Context) (*ResolvedCred, error) {
	if r == nil {
		return nil, ErrVaultRequired
	}
	user := auth.UserFrom(ctx)
	if user == nil || user.ID <= 0 {
		return nil, ErrVaultRequired
	}
	return r.Resolve(ctx, user, auth.SessionTokenFrom(ctx))
}

// Resolve resolves SMB credentials for (user, sessionToken).
func (r *Resolver) Resolve(ctx context.Context, user *model.User, sessionToken string) (*ResolvedCred, error) {
	if r == nil || user == nil || user.ID <= 0 {
		return nil, ErrVaultRequired
	}

	// Tier 1: Envelope-encrypted per-user vault record.
	if r.Store != nil {
		row, err := r.Store.GetUserSMBCredential(ctx, user.ID)
		if err == nil && row != nil {
			if r.KeyRing == nil || !r.KeyRing.Enabled() {
				return nil, secretbox.ErrNoKey
			}
			pt, oerr := r.KeyRing.OpenEnvelope(secretbox.Envelope{
				KeyID:        row.DEKKeyID,
				EncryptedDEK: row.EncryptedDEK,
				Ciphertext:   row.Ciphertext,
				Nonce:        row.Nonce,
			}, AAD(user.ID))
			if oerr != nil {
				// Fail closed on decryption failure — never silently downgrade.
				return nil, fmt.Errorf("smbvault: open vault credential for user %d: %w", user.ID, oerr)
			}
			username := strings.TrimSpace(row.SMBUsername)
			if username == "" {
				username = defaultSMBUsername(user)
			}
			return &ResolvedCred{
				UserID:     user.ID,
				Username:   username,
				Password:   pt,
				Generation: row.CredentialGeneration,
				Source:     "vault",
			}, nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("smbvault: lookup user %d: %w", user.ID, err)
		}
	}

	// Tier 2: Volatile encrypted session-RAM fallback (local/LDAP ONLY).
	method := r.Sessions.AuthMethod(sessionToken)
	if allowsRAMFallback(method) {
		if uname, pw, ok := r.Sessions.Get(sessionToken, user.ID); ok {
			if uname == "" {
				uname = defaultSMBUsername(user)
			}
			return &ResolvedCred{
				UserID:     user.ID,
				Username:   uname,
				Password:   pw,
				Generation: 0,
				Source:     "session_ram",
			}, nil
		}
	}

	// Tier 3: OIDC/SSO or missing credentials -> explicit hard failure.
	return nil, ErrVaultRequired
}

func defaultSMBUsername(u *model.User) string {
	if u == nil {
		return ""
	}
	if strings.TrimSpace(u.Username) != "" {
		return strings.TrimSpace(u.Username)
	}
	if local, _, ok := strings.Cut(strings.TrimSpace(u.Email), "@"); ok && local != "" {
		return local
	}
	return strings.TrimSpace(u.Email)
}
