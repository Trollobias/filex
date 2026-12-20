package handlers

import (
	"errors"
	"net/http"

	"github.com/brf-tech/filex/backend/internal/smbvault"
	"github.com/brf-tech/filex/backend/internal/storage"
)

// writeStorageErr translates storage/SMB/vault/sentinel errors into accurate
// HTTP status codes without conflating ACCESS_DENIED with read-only or silently
// swallowing vault_required errors.
func writeStorageErr(w http.ResponseWriter, r *http.Request, op string, err error) {
	switch {
	case errors.Is(err, smbvault.ErrVaultRequired):
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{
			"error": "SMB credentials required",
			"code":  "vault_required",
		})
	case errors.Is(err, storage.ErrPermission):
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "permission denied",
			"code":  "permission_denied",
		})
	case errors.Is(err, storage.ErrSentinelMissing):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": err.Error(),
			"code":  "sentinel_missing",
		})
	case errors.Is(err, storage.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	case errors.Is(err, storage.ErrReadOnly):
		writeReadOnly(w, r, http.StatusForbidden)
	default:
		writeInternal(w, r, op, err)
	}
}
