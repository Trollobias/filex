package immichbridge

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/brf-tech/filex/backend/internal/config"
	"github.com/brf-tech/filex/backend/internal/db"
	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/storage"
)

// Service implements Option 1 (Snapshot & Replay) between filex and Immich.
type Service struct {
	Store         db.Store
	Client        *Client
	Rules         []LibraryRule
	Enabled       bool
	WebhookSecret string
	Timeout       time.Duration
	PollInterval  time.Duration
	MaxWait       time.Duration
	MaxHashBytes  int64
	SyncAlbums    bool
	SyncShares    bool

	wake chan struct{}

	mu           sync.Mutex
	storageNames map[int64]string
}

// NewService constructs an Immich bridge Service from config.
func NewService(store db.Store, cfg *config.Config) *Service {
	var ic config.ImmichConfig
	if cfg != nil {
		ic = cfg.Immich
	}
	timeout := time.Duration(ic.TimeoutS) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	poll := time.Duration(ic.ScanPollIntervalS) * time.Second
	if poll <= 0 {
		poll = 2 * time.Second
	}
	maxWait := time.Duration(ic.ScanMaxWaitS) * time.Second
	if maxWait <= 0 {
		maxWait = 120 * time.Second
	}
	maxHash := int64(ic.MaxHashMB) * 1024 * 1024
	if ic.MaxHashMB < 0 {
		maxHash = 0
	} else if ic.MaxHashMB == 0 {
		maxHash = 512 * 1024 * 1024
	}
	return &Service{
		Store:         store,
		Client:        NewClient(ic.APIURL, ic.APIKey, timeout),
		Rules:         ParseLibraryMap(ic.LibraryMap),
		Enabled:       ic.Enabled,
		WebhookSecret: ic.WebhookSecret,
		Timeout:       timeout,
		PollInterval:  poll,
		MaxWait:       maxWait,
		MaxHashBytes:  maxHash,
		SyncAlbums:    ic.SyncAlbums,
		SyncShares:    ic.SyncShares,
		wake:          make(chan struct{}, 1),
		storageNames:  make(map[int64]string),
	}
}

func (s *Service) active() bool {
	return s != nil && s.Enabled && s.Store != nil && s.Client != nil && s.Client.BaseURL != "" && s.Client.APIKey != ""
}

func (s *Service) storageName(ctx context.Context, storageID int64) string {
	s.mu.Lock()
	if name, ok := s.storageNames[storageID]; ok {
		s.mu.Unlock()
		return name
	}
	s.mu.Unlock()
	if s.Store == nil {
		return ""
	}
	st, err := s.Store.GetStorage(ctx, storageID)
	if err != nil || st == nil {
		return ""
	}
	s.mu.Lock()
	s.storageNames[storageID] = st.Name
	s.mu.Unlock()
	return st.Name
}

// BeforeMove captures a pre-move Immich metadata snapshot and SHA-1 digest.
// Fail-open per ADR-002: any Immich error/timeout logs a warning and returns nil.
func (s *Service) BeforeMove(ctx context.Context, storageID int64, oldRel, newRel string, userID int64, drv storage.Driver) error {
	if !s.active() {
		return nil
	}
	stName := s.storageName(ctx, storageID)
	libID, oldImmich, ok := Resolve(s.Rules, storageID, stName, oldRel)
	if !ok {
		return nil
	}
	_, newImmich, okNew := Resolve(s.Rules, storageID, stName, newRel)
	if !okNew {
		return nil
	}

	var sha1Hex string
	var fileSize int64
	if drv != nil {
		if st, err := drv.Stat(ctx, cleanRel(oldRel)); err == nil && st.Kind != storage.KindDirectory {
			fileSize = st.Size
			if s.MaxHashBytes > 0 && st.Size >= 0 && st.Size <= s.MaxHashBytes {
				if sum, herr := computeSHA1(ctx, drv, cleanRel(oldRel)); herr == nil {
					sha1Hex = sum
				} else {
					slog.Warn("immich bridge: pre-move sha1 failed (continuing fail-open)",
						slog.Int64("storage", storageID), slog.String("path", oldRel), slog.String("err", herr.Error()))
				}
			}
		}
	}

	snap := AssetSnapshot{}
	var oldAssetID string
	tctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	asset, err := s.Client.LookupAssetByOriginalPath(tctx, libID, oldImmich)
	if err != nil {
		slog.Warn("immich bridge: pre-move snapshot lookup failed (fail-open)",
			slog.Int64("storage", storageID), slog.String("old_path", oldImmich), slog.String("err", err.Error()))
	} else if asset != nil {
		oldAssetID = asset.ID
		snap.AssetID = asset.ID
		snap.IsFavorite = asset.IsFavorite
		snap.IsArchived = asset.IsArchived
		if asset.ExifInfo != nil {
			snap.Description = asset.ExifInfo.Description
		}
		for _, tag := range asset.Tags {
			snap.TagIDs = append(snap.TagIDs, tag.ID)
		}
		if albums, aerr := s.Client.GetAssetAlbums(tctx, asset.ID); aerr == nil {
			for _, alb := range albums {
				snap.AlbumIDs = append(snap.AlbumIDs, alb.ID)
			}
		} else {
			slog.Warn("immich bridge: pre-move album lookup failed (fail-open)",
				slog.String("asset_id", asset.ID), slog.String("err", aerr.Error()))
		}
	}

	snapBytes, _ := json.Marshal(snap)
	if _, err := s.Store.CreateImmichBridgeJob(ctx, &model.ImmichBridgeJob{
		EventType:     "move",
		StorageID:     storageID,
		UserID:        userID,
		OldRel:        cleanRel(oldRel),
		NewRel:        cleanRel(newRel),
		LibraryID:     libID,
		OldImmichPath: oldImmich,
		NewImmichPath: newImmich,
		SHA1:          sha1Hex,
		FileSize:      fileSize,
		OldAssetID:    oldAssetID,
		SnapshotJSON:  string(snapBytes),
		Status:        model.ImmichJobSnapshotted,
	}); err != nil {
		slog.Warn("immich bridge: persist pre-move snapshot failed (fail-open)",
			slog.Int64("storage", storageID), slog.String("err", err.Error()))
	}
	return nil
}

// AfterMove queues the pre-move snapshot (or creates a queued job) and wakes the worker.
func (s *Service) AfterMove(ctx context.Context, storageID int64, oldRel, newRel string, userID int64, sha1Hex string) {
	if !s.active() {
		return
	}
	oldC := cleanRel(oldRel)
	newC := cleanRel(newRel)
	if _, err := s.Store.MarkLatestImmichSnapshotQueued(ctx, storageID, oldC, newC); err == nil {
		s.notifyWorker()
		return
	}
	stName := s.storageName(ctx, storageID)
	libID, oldImmich, okOld := Resolve(s.Rules, storageID, stName, oldC)
	_, newImmich, okNew := Resolve(s.Rules, storageID, stName, newC)
	if !okOld || !okNew {
		return
	}
	if _, err := s.Store.CreateImmichBridgeJob(ctx, &model.ImmichBridgeJob{
		EventType:     "move",
		StorageID:     storageID,
		UserID:        userID,
		OldRel:        oldC,
		NewRel:        newC,
		LibraryID:     libID,
		OldImmichPath: oldImmich,
		NewImmichPath: newImmich,
		SHA1:          sha1Hex,
		Status:        model.ImmichJobQueued,
	}); err == nil {
		s.notifyWorker()
	}
}

// AfterCopy queues a rescan + optional folder-to-album sync for a copied file.
func (s *Service) AfterCopy(ctx context.Context, storageID int64, oldRel, newRel string, userID int64, sha1Hex string) {
	if !s.active() {
		return
	}
	stName := s.storageName(ctx, storageID)
	libID, oldImmich, okOld := Resolve(s.Rules, storageID, stName, oldRel)
	_, newImmich, okNew := Resolve(s.Rules, storageID, stName, newRel)
	if !okOld || !okNew {
		return
	}
	if _, err := s.Store.CreateImmichBridgeJob(ctx, &model.ImmichBridgeJob{
		EventType:     "copy",
		StorageID:     storageID,
		UserID:        userID,
		OldRel:        cleanRel(oldRel),
		NewRel:        cleanRel(newRel),
		LibraryID:     libID,
		OldImmichPath: oldImmich,
		NewImmichPath: newImmich,
		SHA1:          sha1Hex,
		Status:        model.ImmichJobQueued,
	}); err == nil {
		s.notifyWorker()
	}
}

// SyncGrantChange optionally mirrors a filex Folder access grant onto the
// corresponding Immich album when FILEX_IMMICH_SYNC_SHARES is enabled.
func (s *Service) SyncGrantChange(ctx context.Context, storageID int64, rel string, userEmail, level string, removed bool) {
	if !s.active() || !s.SyncShares || removed || userEmail == "" {
		return
	}
	stName := s.storageName(ctx, storageID)
	if _, _, ok := Resolve(s.Rules, storageID, stName, rel); !ok {
		return
	}
	folderName := albumNameForRel(cleanRel(rel), true)
	if folderName == "" {
		return
	}
	tctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	albums, err := s.Client.ListAlbums(tctx)
	if err != nil {
		slog.Warn("immich bridge: list albums for grant sync failed", slog.String("err", err.Error()))
		return
	}
	var albumID string
	for _, a := range albums {
		if a.AlbumName == folderName {
			albumID = a.ID
			break
		}
	}
	if albumID == "" {
		return
	}
	users, err := s.Client.ListUsers(tctx)
	if err != nil {
		slog.Warn("immich bridge: list users for grant sync failed", slog.String("err", err.Error()))
		return
	}
	var immichUID string
	for _, u := range users {
		if strings.EqualFold(u.Email, userEmail) {
			immichUID = u.ID
			break
		}
	}
	if immichUID == "" {
		return
	}
	role := "viewer"
	if strings.EqualFold(level, "editor") || strings.EqualFold(level, "owner") {
		role = "editor"
	}
	if err := s.Client.AddAlbumUsers(tctx, albumID, []string{immichUID}, role); err != nil {
		slog.Warn("immich bridge: share album sync failed",
			slog.String("album_id", albumID), slog.String("err", err.Error()))
	}
}

// RunWorker processes queued Immich Snapshot & Replay jobs until ctx is canceled.
func (s *Service) RunWorker(ctx context.Context) {
	if !s.active() {
		return
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		s.DrainOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-ticker.C:
		}
	}
}

// DrainOnce processes all currently queued jobs once.
func (s *Service) DrainOnce(ctx context.Context) {
	if !s.active() {
		return
	}
	jobs, err := s.Store.ListImmichBridgeJobsByStatus(ctx, model.ImmichJobQueued, 50)
	if err != nil {
		slog.Warn("immich bridge: list queued jobs failed", slog.String("err", err.Error()))
		return
	}
	for _, job := range jobs {
		if ctx.Err() != nil {
			return
		}
		_ = s.ProcessJob(ctx, job)
	}
}

// ProcessJob executes the post-move scan, polling, SHA-1 verification, and
// metadata/album replay for a single job.
func (s *Service) ProcessJob(ctx context.Context, job *model.ImmichBridgeJob) error {
	if !s.active() || job == nil {
		return nil
	}
	attempts := job.Attempts + 1
	if err := s.Client.ScanLibrary(ctx, job.LibraryID); err != nil {
		_ = s.Store.UpdateImmichBridgeJobStatus(ctx, job.ID, model.ImmichJobDeadLetter, attempts, "scan_trigger_failed: "+err.Error())
		slog.Warn("immich bridge: library scan trigger failed",
			slog.Int64("job_id", job.ID), slog.String("library_id", job.LibraryID), slog.String("err", err.Error()))
		return err
	}

	deadline := time.Now().Add(s.MaxWait)
	wait := s.PollInterval
	var found *Asset
	for {
		asset, err := s.Client.LookupAssetByOriginalPath(ctx, job.LibraryID, job.NewImmichPath)
		if err == nil && asset != nil {
			found = asset
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			_ = s.Store.UpdateImmichBridgeJobStatus(ctx, job.ID, model.ImmichJobDeadLetter, attempts, "scan_timeout")
			slog.Warn("immich bridge: asset not found after scan timeout; moved to dead_letter",
				slog.Int64("job_id", job.ID), slog.String("new_path", job.NewImmichPath))
			return errors.New("immich bridge: scan timeout")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		if wait < 10*time.Second {
			wait *= 2
			if wait > 10*time.Second {
				wait = 10 * time.Second
			}
		}
	}

	if job.SHA1 != "" && !ChecksumsMatch(job.SHA1, found.Checksum) {
		_ = s.Store.UpdateImmichBridgeJobStatus(ctx, job.ID, model.ImmichJobDeadLetter, attempts, "checksum_mismatch")
		slog.Warn("immich bridge: checksum mismatch on post-move asset; moved to dead_letter",
			slog.Int64("job_id", job.ID), slog.String("asset_id", found.ID), slog.String("new_path", job.NewImmichPath))
		return errors.New("immich bridge: checksum mismatch")
	}

	var snap AssetSnapshot
	if job.SnapshotJSON != "" {
		_ = json.Unmarshal([]byte(job.SnapshotJSON), &snap)
	}
	if snap.Description != "" || snap.IsFavorite || snap.IsArchived {
		desc := snap.Description
		fav := snap.IsFavorite
		arch := snap.IsArchived
		if err := s.Client.UpdateAsset(ctx, found.ID, UpdateAssetRequest{
			Description: &desc,
			IsFavorite:  &fav,
			IsArchived:  &arch,
		}); err != nil {
			_ = s.Store.UpdateImmichBridgeJobStatus(ctx, job.ID, model.ImmichJobDeadLetter, attempts, "replay_metadata_failed: "+err.Error())
			return err
		}
	}
	for _, albumID := range snap.AlbumIDs {
		if err := s.Client.AddAssetsToAlbum(ctx, albumID, []string{found.ID}); err != nil {
			_ = s.Store.UpdateImmichBridgeJobStatus(ctx, job.ID, model.ImmichJobDeadLetter, attempts, "replay_album_failed: "+err.Error())
			return err
		}
	}
	if s.SyncAlbums {
		if folderAlbum := albumNameForRel(job.NewRel, false); folderAlbum != "" {
			if err := s.ensureFolderAlbum(ctx, folderAlbum, found.ID); err != nil {
				slog.Warn("immich bridge: folder-to-album sync failed",
					slog.Int64("job_id", job.ID), slog.String("album", folderAlbum), slog.String("err", err.Error()))
			}
		}
	}

	return s.Store.UpdateImmichBridgeJobStatus(ctx, job.ID, model.ImmichJobCompleted, attempts, "")
}

func (s *Service) ensureFolderAlbum(ctx context.Context, albumName, assetID string) error {
	albums, err := s.Client.ListAlbums(ctx)
	if err != nil {
		return err
	}
	var targetID string
	for _, a := range albums {
		if a.AlbumName == albumName {
			targetID = a.ID
			break
		}
	}
	if targetID == "" {
		created, err := s.Client.CreateAlbum(ctx, albumName)
		if err != nil {
			return err
		}
		targetID = created.ID
	}
	return s.Client.AddAssetsToAlbum(ctx, targetID, []string{assetID})
}

// WebhookPayload is the signed event shape accepted by HandleWebhook.
type WebhookPayload struct {
	EventID   string `json:"event_id"`
	EventType string `json:"event_type"` // "move" | "rename" | "copy"
	StorageID int64  `json:"storage_id"`
	UserID    int64  `json:"user_id"`
	OldPath   string `json:"old_path"`
	NewPath   string `json:"new_path"`
	Checksum  string `json:"checksum,omitempty"`
}

// VerifyWebhookSignature validates `X-Filex-Signature: sha256=<hex>` with HMAC-SHA256.
func VerifyWebhookSignature(secret string, body []byte, sigHeader string) bool {
	if secret == "" || sigHeader == "" {
		return false
	}
	rawSig := strings.TrimPrefix(strings.TrimSpace(sigHeader), "sha256=")
	got, err := hex.DecodeString(rawSig)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := mac.Sum(nil)
	return hmac.Equal(got, expected)
}

// HandleWebhook handles POST /api/integrations/immich/webhook.
func (s *Service) HandleWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.active() {
		http.Error(w, `{"error":"immich bridge disabled"}`, http.StatusServiceUnavailable)
		return
	}
	if s.WebhookSecret == "" {
		http.Error(w, `{"error":"webhook secret not configured"}`, http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
		return
	}
	if !VerifyWebhookSignature(s.WebhookSecret, body, r.Header.Get("X-Filex-Signature")) {
		http.Error(w, `{"error":"invalid webhook signature"}`, http.StatusUnauthorized)
		return
	}
	var payload WebhookPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
		return
	}
	if payload.StorageID <= 0 || payload.NewPath == "" {
		http.Error(w, `{"error":"missing storage_id or new_path"}`, http.StatusBadRequest)
		return
	}
	dedupe := strings.TrimSpace(payload.EventID)
	if dedupe == "" {
		h := sha256.Sum256(body)
		dedupe = hex.EncodeToString(h[:])
	}
	if existing, err := s.Store.GetImmichBridgeJobByDedupe(r.Context(), dedupe); err == nil && existing != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "deduped": true, "job_id": existing.ID})
		return
	}
	stName := s.storageName(r.Context(), payload.StorageID)
	libID, oldImmich, okOld := Resolve(s.Rules, payload.StorageID, stName, payload.OldPath)
	_, newImmich, okNew := Resolve(s.Rules, payload.StorageID, stName, payload.NewPath)
	if !okOld || !okNew {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "ignored": true})
		return
	}
	evType := strings.ToLower(strings.TrimSpace(payload.EventType))
	if evType == "" || evType == "rename" {
		evType = "move"
	}
	job, err := s.Store.CreateImmichBridgeJob(r.Context(), &model.ImmichBridgeJob{
		DedupeKey:     dedupe,
		EventType:     evType,
		StorageID:     payload.StorageID,
		UserID:        payload.UserID,
		OldRel:        cleanRel(payload.OldPath),
		NewRel:        cleanRel(payload.NewPath),
		LibraryID:     libID,
		OldImmichPath: oldImmich,
		NewImmichPath: newImmich,
		SHA1:          payload.Checksum,
		Status:        model.ImmichJobQueued,
	})
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusInternalServerError)
		return
	}
	s.notifyWorker()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "job_id": job.ID})
}

func (s *Service) notifyWorker() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func computeSHA1(ctx context.Context, drv storage.Driver, rel string) (string, error) {
	rc, err := drv.Read(ctx, rel)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	h := sha1.New()
	if _, err := io.Copy(h, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ChecksumsMatch compares a hex SHA-1 digest against Immich's asset checksum
// (which may be base64-encoded 20-byte SHA-1 or hex-encoded).
func ChecksumsMatch(expectedHex, immichChecksum string) bool {
	expectedHex = strings.ToLower(strings.TrimSpace(expectedHex))
	immichChecksum = strings.TrimSpace(immichChecksum)
	if expectedHex == "" || immichChecksum == "" {
		return false
	}
	if strings.EqualFold(expectedHex, immichChecksum) {
		return true
	}
	if raw, err := base64.StdEncoding.DecodeString(immichChecksum); err == nil {
		return strings.EqualFold(expectedHex, hex.EncodeToString(raw))
	}
	return false
}

func albumNameForRel(rel string, isDir bool) string {
	dir := rel
	if !isDir {
		dir = path.Dir(rel)
	}
	dir = strings.Trim(dir, "/")
	if dir == "" || dir == "." {
		return ""
	}
	return dir
}
