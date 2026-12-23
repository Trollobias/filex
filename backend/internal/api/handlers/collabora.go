package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/brf-tech/filex/backend/internal/acl"
	"github.com/brf-tech/filex/backend/internal/auth"
	"github.com/brf-tech/filex/backend/internal/collabora"
	"github.com/brf-tech/filex/backend/internal/db"
	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/storage"
)

// Collabora exposes the authenticated launch config endpoint and the public
// WOPI endpoints (/wopi/files/{file_id}*) protected by signed WOPI tokens.
type Collabora struct {
	Service         *collabora.Service
	Store           db.Store
	StorageResolver func(int64) (storage.Driver, error)
	ACL             *acl.Resolver
}

func NewCollabora(svc *collabora.Service, store db.Store, resolver func(int64) (storage.Driver, error)) *Collabora {
	return &Collabora{Service: svc, Store: store, StorageResolver: resolver}
}

func (h *Collabora) AttachACL(r *acl.Resolver) { h.ACL = r }

type collaboraConfigReq struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
}

// Config handles POST /api/files/collabora/config for an authenticated user.
func (h *Collabora) Config(w http.ResponseWriter, r *http.Request) {
	if h.Service == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "collabora not configured"})
		return
	}
	cfg := h.Service.ResolveConfig(r.Context())
	if !cfg.Enabled || cfg.URL == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "collabora not configured"})
		return
	}
	var req collaboraConfigReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	adapter, rel := splitAdapterPath(req.Path)
	if adapter == "" || rel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path must name a storage and file"})
		return
	}
	st, err := h.Store.GetStorageByName(r.Context(), adapter)
	if err != nil || st == nil || !st.Enabled || !scopeOf(r.Context()).CanAccessStorage(st.ID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "storage not found"})
		return
	}
	rel = acl.CleanRel(rel)
	if !rootAllowsIn(r.Context(), st, rel) {
		refuseOutsideRoot(w, r)
		return
	}
	u := auth.UserFrom(r.Context())
	if u == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	canWrite := !st.ReadOnly && !u.IsViewer()
	if h.ACL != nil {
		set, err := h.ACL.LoadSet(r.Context(), u, st)
		if err != nil || set == nil || set.Effective(rel) < acl.LevelViewer {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if set.Effective(rel) < acl.LevelEditor {
			canWrite = false
		}
	}

	// Verify storage driver & per-user SMB vault access before minting token.
	drv, err := h.StorageResolver(st.ID)
	if err != nil {
		writeDriverErr(w, r, "collabora_config", err)
		return
	}
	ctx := r.Context()
	if _, err := drv.Stat(ctx, rel); err != nil {
		writeDriverErr(w, r, "collabora_stat", err)
		return
	}

	mode := "view"
	if canWrite && strings.ToLower(strings.TrimSpace(req.Mode)) != "view" {
		mode = "edit"
	}
	ext := strings.TrimPrefix(path.Ext(rel), ".")
	actionURL, resolvedMode, err := h.Service.Discovery.ActionURL(ctx, cfg.InternalURL, ext, mode)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if resolvedMode == "view" {
		canWrite = false
	}

	var credGen int64
	if h.Store != nil {
		if cred, err := h.Store.GetUserSMBCredential(ctx, u.ID); err == nil && cred != nil {
			credGen = cred.CredentialGeneration
		}
	}

	ttl := time.Hour
	exp := time.Now().Add(ttl)
	fileID := collabora.EncodeFileID(st.ID, rel)
	tok, err := h.Service.SignToken(collabora.TokenClaims{
		UserID:    u.ID,
		StorageID: st.ID,
		Path:      rel,
		CanWrite:  canWrite,
		CredGen:   credGen,
		Exp:       exp.Unix(),
	})
	if err != nil {
		writeInternal(w, r, "Collabora.SignToken", err)
		return
	}

	wopiBase := strings.TrimRight(cfg.WOPBaseURL, "/")
	if wopiBase == "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		wopiBase = scheme + "://" + r.Host
	}
	wopiSrc := wopiBase + "/wopi/files/" + fileID

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"actionUrl":      actionURL,
		"accessToken":    tok,
		"accessTokenTtl": exp.UnixMilli(),
		"wopiSrc":        wopiSrc,
		"mode":           resolvedMode,
		"fileName":       path.Base(rel),
	})
}

func wopiTokenFromRequest(r *http.Request) string {
	if q := strings.TrimSpace(r.URL.Query().Get("access_token")); q != "" {
		return q
	}
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ") {
		return strings.TrimSpace(authHdr[7:])
	}
	return ""
}

type wopiContext struct {
	claims  collabora.TokenClaims
	user    *model.User
	storage *model.Storage
	driver  storage.Driver
	rel     string
	ctx     context.Context
}

func (h *Collabora) authenticateWOPI(w http.ResponseWriter, r *http.Request, requireWrite bool) (*wopiContext, bool) {
	if h.Service == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "collabora not configured"})
		return nil, false
	}
	cfg := h.Service.ResolveConfig(r.Context())
	if !h.Service.CheckOrigin(r, cfg) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return nil, false
	}
	fileID := chi.URLParam(r, "file_id")
	tok := wopiTokenFromRequest(r)
	claims, err := h.Service.VerifyToken(tok, fileID)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, false
	}
	if requireWrite && !claims.CanWrite {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "read-only token"})
		return nil, false
	}
	u, err := h.Store.GetUser(r.Context(), claims.UserID)
	if err != nil || u == nil || !u.Enabled {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, false
	}
	if cred, err := h.Store.GetUserSMBCredential(r.Context(), u.ID); err == nil && cred != nil {
		if cred.CredentialGeneration != claims.CredGen {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "credential generation changed"})
			return nil, false
		}
	}
	st, err := h.Store.GetStorage(r.Context(), claims.StorageID)
	if err != nil || st == nil || !st.Enabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "storage not found"})
		return nil, false
	}
	rel := acl.CleanRel(claims.Path)
	if h.ACL != nil {
		set, err := h.ACL.LoadSet(r.Context(), u, st)
		if err != nil || set == nil || set.Effective(rel) < acl.LevelViewer {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return nil, false
		}
		if requireWrite && (st.ReadOnly || u.IsViewer() || set.Effective(rel) < acl.LevelEditor) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return nil, false
		}
	}
	ctx := auth.WithUser(r.Context(), u)
	drv, err := h.StorageResolver(st.ID)
	if err != nil {
		writeDriverErr(w, r, "wopi_driver", err)
		return nil, false
	}
	return &wopiContext{
		claims:  claims,
		user:    u,
		storage: st,
		driver:  drv,
		rel:     rel,
		ctx:     ctx,
	}, true
}

// CheckFileInfo handles GET /wopi/files/{file_id}.
func (h *Collabora) CheckFileInfo(w http.ResponseWriter, r *http.Request) {
	wc, ok := h.authenticateWOPI(w, r, false)
	if !ok {
		return
	}
	info, err := wc.driver.Stat(wc.ctx, wc.rel)
	if err != nil {
		writeDriverErr(w, r, "wopi_stat", err)
		return
	}
	friendly := wc.user.DisplayName
	if friendly == "" {
		friendly = wc.user.Username
	}
	if friendly == "" {
		friendly = wc.user.Email
	}
	canWrite := wc.claims.CanWrite && !wc.storage.ReadOnly && !wc.user.IsViewer()
	if h.ACL != nil {
		if set, err := h.ACL.LoadSet(wc.ctx, wc.user, wc.storage); err != nil || set == nil || set.Effective(wc.rel) < acl.LevelEditor {
			canWrite = false
		}
	}
	version := strconv.FormatInt(info.Mtime.UnixNano(), 10)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"BaseFileName":            path.Base(wc.rel),
		"Size":                    info.Size,
		"OwnerId":                 strconv.FormatInt(wc.user.ID, 10),
		"UserId":                  strconv.FormatInt(wc.user.ID, 10),
		"UserFriendlyName":        friendly,
		"Version":                 version,
		"UserCanWrite":            canWrite,
		"UserCanNotWriteRelative": true,
		"SupportsLocks":           true,
		"SupportsUpdate":          true,
	})
}

// GetFile handles GET /wopi/files/{file_id}/contents.
func (h *Collabora) GetFile(w http.ResponseWriter, r *http.Request) {
	wc, ok := h.authenticateWOPI(w, r, false)
	if !ok {
		return
	}
	rc, err := wc.driver.Read(wc.ctx, wc.rel)
	if err != nil {
		writeDriverErr(w, r, "wopi_open", err)
		return
	}
	defer rc.Close()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = io.Copy(w, rc)
}

// PutFile handles POST /wopi/files/{file_id}/contents.
func (h *Collabora) PutFile(w http.ResponseWriter, r *http.Request) {
	wc, ok := h.authenticateWOPI(w, r, true)
	if !ok {
		return
	}
	wdrv, ok := wc.driver.(storage.Writer)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "storage driver does not support writes"})
		return
	}
	lockHdr := r.Header.Get("X-WOPI-Lock")
	if existing, allowed := h.Service.Locks.CheckPut(wc.storage.ID, wc.rel, lockHdr, time.Now()); !allowed {
		w.Header().Set("X-WOPI-Lock", existing)
		w.WriteHeader(http.StatusConflict)
		return
	}
	size := r.ContentLength
	if err := wdrv.Write(wc.ctx, wc.rel, r.Body, size); err != nil {
		if errors.Is(err, storage.ErrPermission) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission denied"})
			return
		}
		writeDriverErr(w, r, "wopi_write", err)
		return
	}
	if h.Service.Sync != nil {
		h.Service.Sync.Write(wc.ctx, wc.storage, wc.rel, size, "")
	}
	now := time.Now().UTC()
	if info, err := wc.driver.Stat(wc.ctx, wc.rel); err == nil {
		now = info.Mtime.UTC()
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"LastModifiedTime": now.Format(time.RFC3339),
	})
}

// Lock handles POST /wopi/files/{file_id} (LOCK, GET_LOCK, REFRESH_LOCK, UNLOCK).
func (h *Collabora) Lock(w http.ResponseWriter, r *http.Request) {
	override := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-WOPI-Override")))
	requireWrite := override != "GET_LOCK"
	wc, ok := h.authenticateWOPI(w, r, requireWrite)
	if !ok {
		return
	}
	lockID := r.Header.Get("X-WOPI-Lock")
	now := time.Now()
	switch override {
	case "GET_LOCK":
		cur := h.Service.Locks.GetLock(wc.storage.ID, wc.rel, now)
		w.Header().Set("X-WOPI-Lock", cur)
		w.WriteHeader(http.StatusOK)
	case "LOCK":
		if lockID == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if cur, ok := h.Service.Locks.Lock(wc.storage.ID, wc.rel, lockID, now); !ok {
			w.Header().Set("X-WOPI-Lock", cur)
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("X-WOPI-Lock", lockID)
		w.WriteHeader(http.StatusOK)
	case "REFRESH_LOCK":
		if lockID == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if cur, ok := h.Service.Locks.RefreshLock(wc.storage.ID, wc.rel, lockID, now); !ok {
			w.Header().Set("X-WOPI-Lock", cur)
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("X-WOPI-Lock", lockID)
		w.WriteHeader(http.StatusOK)
	case "UNLOCK":
		if lockID == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if cur, ok := h.Service.Locks.Unlock(wc.storage.ID, wc.rel, lockID, now); !ok {
			w.Header().Set("X-WOPI-Lock", cur)
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("X-WOPI-Lock", "")
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}
