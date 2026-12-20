package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/brf-tech/filex/backend/internal/acl"
	"github.com/brf-tech/filex/backend/internal/auth"
	"github.com/brf-tech/filex/backend/internal/db"
	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/secretbox"
	"github.com/brf-tech/filex/backend/internal/smbvault"
	"github.com/brf-tech/filex/backend/internal/storage/drivers/smb"
)

// SMBCredentials serves self-service per-user SMB credential vault endpoints
// under /api/auth/smb-credentials. Secrets are envelope-encrypted at rest and
// never returned in responses.
type SMBCredentials struct {
	Store    db.Store
	KeyRing  *secretbox.KeyRing
	Pool     *smb.Pool
	Sessions *smbvault.SessionCache
	ACL      *acl.Resolver
	DirCache *DirCache
}

// NewSMBCredentials constructs the handler.
func NewSMBCredentials(store db.Store, ring *secretbox.KeyRing, pool *smb.Pool, sessions *smbvault.SessionCache, aclRes *acl.Resolver) *SMBCredentials {
	return &SMBCredentials{
		Store:    store,
		KeyRing:  ring,
		Pool:     pool,
		Sessions: sessions,
		ACL:      aclRes,
	}
}

// Get returns the authenticated user's SMB vault metadata (never secret bytes).
func (h *SMBCredentials) Get(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	u := auth.UserFrom(r.Context())
	if u == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	row, err := h.Store.GetUserSMBCredential(r.Context(), u.ID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, http.StatusOK, map[string]any{
				"configured": false,
			})
			return
		}
		writeInternal(w, r, "smb credentials get", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configured":            true,
		"smb_username":          row.SMBUsername,
		"dek_key_id":            row.DEKKeyID,
		"fallback_to_login":     row.FallbackToLogin,
		"credential_generation": row.CredentialGeneration,
		"last_verified_at":      row.LastVerifiedAt,
		"updated_at":            row.UpdatedAt,
	})
}

type putSMBCredReq struct {
	SMBUsername     string `json:"smb_username"`
	Password        string `json:"password"`
	FallbackToLogin *bool  `json:"fallback_to_login,omitempty"`
}

// Put envelope-encrypts and stores the user's SMB credentials, increments
// credential_generation, evicts stale pooled SMB sessions, and bumps acl_version.
func (h *SMBCredentials) Put(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	u := auth.UserFrom(r.Context())
	if u == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if h.KeyRing == nil || !h.KeyRing.Enabled() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "credential vault encryption key is not configured",
			"code":  "no_secret_key",
		})
		return
	}
	var req putSMBCredReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	username := strings.TrimSpace(req.SMBUsername)
	if username == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "smb_username is required"})
		return
	}
	if req.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password is required"})
		return
	}
	pwBytes := []byte(req.Password)
	defer clear(pwBytes)

	env, err := h.KeyRing.SealEnvelope(pwBytes, smbvault.AAD(u.ID))
	if err != nil {
		writeInternal(w, r, "smb credentials seal", err)
		return
	}
	fallback := true
	if req.FallbackToLogin != nil {
		fallback = *req.FallbackToLogin
	}
	saved, err := h.Store.UpsertUserSMBCredential(r.Context(), &model.UserSMBCredential{
		UserID:          u.ID,
		SMBUsername:     username,
		EncryptedDEK:    env.EncryptedDEK,
		DEKKeyID:        env.KeyID,
		Ciphertext:      env.Ciphertext,
		Nonce:           env.Nonce,
		FallbackToLogin: fallback,
	})
	if err != nil {
		writeInternal(w, r, "smb credentials save", err)
		return
	}
	h.invalidateUser(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"configured":            true,
		"smb_username":          saved.SMBUsername,
		"dek_key_id":            saved.DEKKeyID,
		"fallback_to_login":     saved.FallbackToLogin,
		"credential_generation": saved.CredentialGeneration,
		"updated_at":            saved.UpdatedAt,
	})
}

// Delete removes the user's vault record and evicts pooled SMB sessions.
func (h *SMBCredentials) Delete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	u := auth.UserFrom(r.Context())
	if u == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if err := h.Store.DeleteUserSMBCredential(r.Context(), u.ID); err != nil {
		writeInternal(w, r, "smb credentials delete", err)
		return
	}
	h.invalidateUser(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (h *SMBCredentials) invalidateUser(userID int64) {
	if h.Pool != nil {
		h.Pool.EvictUser(userID)
	}
	if h.ACL != nil {
		h.ACL.BumpACLVersion()
	}
	if h.DirCache != nil {
		h.DirCache.InvalidateUser(userID)
	}
}
