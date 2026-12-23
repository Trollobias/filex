package immichbridge_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/brf-tech/filex/backend/internal/config"
	"github.com/brf-tech/filex/backend/internal/immichbridge"
	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/storage/drivers/local"
	"github.com/brf-tech/filex/backend/internal/testutil"
)

type mockImmich struct {
	mu           sync.Mutex
	scanCalls    int
	searchCalls  int
	updatedAsset map[string]immichbridge.UpdateAssetRequest
	albumAdds    map[string][]string
	albumUsers   map[string][]map[string]string
	postMoveShow bool
	badChecksum  bool
	failLookup   bool
	assetB64Sum  string
}

func (m *mockImmich) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/search/metadata", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "test-immich-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct {
			OriginalPath string `json:"originalPath"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.searchCalls++
		if m.failLookup {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var items []immichbridge.Asset
		switch body.OriginalPath {
		case "/mnt/media/personA/trip/IMG_001.jpg":
			items = append(items, immichbridge.Asset{
				ID:           "old-asset-1",
				OriginalPath: body.OriginalPath,
				Checksum:     m.assetB64Sum,
				IsFavorite:   true,
				IsArchived:   false,
				ExifInfo:     &immichbridge.ExifInfo{Description: "Alps sunrise"},
			})
		case "/mnt/media/personA/archive/IMG_001.jpg":
			if m.postMoveShow {
				sum := m.assetB64Sum
				if m.badChecksum {
					sum = base64.StdEncoding.EncodeToString([]byte("01234567890123456789"))
				}
				items = append(items, immichbridge.Asset{
					ID:           "new-asset-2",
					OriginalPath: body.OriginalPath,
					Checksum:     sum,
				})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"assets": map[string]any{"items": items},
		})
	})
	mux.HandleFunc("/api/albums", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Get("assetId") == "old-asset-1" {
			_ = json.NewEncoder(w).Encode([]immichbridge.Album{
				{ID: "alb-1", AlbumName: "Favorites 2026"},
			})
			return
		}
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode([]immichbridge.Album{
				{ID: "alb-folder", AlbumName: "personA/archive"},
			})
			return
		}
		if r.Method == http.MethodPost {
			_ = json.NewEncoder(w).Encode(immichbridge.Album{ID: "alb-created", AlbumName: "created"})
		}
	})
	mux.HandleFunc("/api/libraries/lib-1/scan", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.scanCalls++
		m.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	})
	mux.HandleFunc("/api/assets/new-asset-2", func(w http.ResponseWriter, r *http.Request) {
		var req immichbridge.UpdateAssetRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		if m.updatedAsset == nil {
			m.updatedAsset = make(map[string]immichbridge.UpdateAssetRequest)
		}
		m.updatedAsset["new-asset-2"] = req
		m.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/albums/alb-1/assets", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IDs []string `json:"ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		if m.albumAdds == nil {
			m.albumAdds = make(map[string][]string)
		}
		m.albumAdds["alb-1"] = append(m.albumAdds["alb-1"], req.IDs...)
		m.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]immichbridge.User{
			{ID: "immich-u-1", Email: "alice@example.com", Name: "Alice"},
		})
	})
	mux.HandleFunc("/api/albums/alb-folder/users", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			AlbumUsers []map[string]string `json:"albumUsers"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		if m.albumUsers == nil {
			m.albumUsers = make(map[string][]map[string]string)
		}
		m.albumUsers["alb-folder"] = req.AlbumUsers
		m.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func TestImmichBridge_MoveHappyPathAndAlbumReplay(t *testing.T) {
	ctx := context.Background()
	_, store := testutil.NewTestDB(t)
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "personA/trip"), 0o755))
	content := []byte("jpeg-photo-bytes-for-sha1")
	require.NoError(t, os.WriteFile(filepath.Join(root, "personA/trip/IMG_001.jpg"), content, 0o600))
	rawSum := sha1.Sum(content)

	drv := &local.Driver{}
	require.NoError(t, drv.Init(ctx, map[string]any{"path": root}))
	st, err := store.CreateStorage(ctx, &model.Storage{
		Name:       "media",
		Driver:     "local",
		MountPath:  "media",
		ConfigJSON: json.RawMessage(`{"path":"` + root + `"}`),
		Enabled:    true,
	})
	require.NoError(t, err)

	mock := &mockImmich{
		assetB64Sum:  base64.StdEncoding.EncodeToString(rawSum[:]),
		postMoveShow: true,
	}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	svc := immichbridge.NewService(store, &config.Config{
		Immich: config.ImmichConfig{
			Enabled:           true,
			APIURL:            srv.URL,
			APIKey:            "test-immich-key",
			LibraryMap:        "media=lib-1:/mnt/media",
			TimeoutS:          2,
			ScanPollIntervalS: 1,
			ScanMaxWaitS:      5,
			MaxHashMB:         10,
		},
	})
	svc.PollInterval = 10 * time.Millisecond

	require.NoError(t, svc.BeforeMove(ctx, st.ID, "personA/trip/IMG_001.jpg", "personA/archive/IMG_001.jpg", 42, drv))
	svc.AfterMove(ctx, st.ID, "personA/trip/IMG_001.jpg", "personA/archive/IMG_001.jpg", 42, "")
	svc.DrainOnce(ctx)

	completed, err := store.ListImmichBridgeJobsByStatus(ctx, model.ImmichJobCompleted, 10)
	require.NoError(t, err)
	require.Len(t, completed, 1)
	assert.Equal(t, hex.EncodeToString(rawSum[:]), completed[0].SHA1)

	mock.mu.Lock()
	defer mock.mu.Unlock()
	assert.Equal(t, 1, mock.scanCalls)
	upd, ok := mock.updatedAsset["new-asset-2"]
	require.True(t, ok)
	require.NotNil(t, upd.Description)
	assert.Equal(t, "Alps sunrise", *upd.Description)
	require.NotNil(t, upd.IsFavorite)
	assert.True(t, *upd.IsFavorite)
	assert.Equal(t, []string{"new-asset-2"}, mock.albumAdds["alb-1"])
}

func TestImmichBridge_ChecksumMismatchDeadLetters(t *testing.T) {
	ctx := context.Background()
	_, store := testutil.NewTestDB(t)
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "personA/trip"), 0o755))
	content := []byte("original-photo")
	require.NoError(t, os.WriteFile(filepath.Join(root, "personA/trip/IMG_001.jpg"), content, 0o600))
	rawSum := sha1.Sum(content)

	drv := &local.Driver{}
	require.NoError(t, drv.Init(ctx, map[string]any{"path": root}))
	st, err := store.CreateStorage(ctx, &model.Storage{
		Name:       "media",
		Driver:     "local",
		MountPath:  "media",
		ConfigJSON: json.RawMessage(`{"path":"` + root + `"}`),
		Enabled:    true,
	})
	require.NoError(t, err)

	mock := &mockImmich{
		assetB64Sum:  base64.StdEncoding.EncodeToString(rawSum[:]),
		postMoveShow: true,
		badChecksum:  true,
	}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	svc := immichbridge.NewService(store, &config.Config{
		Immich: config.ImmichConfig{
			Enabled:    true,
			APIURL:     srv.URL,
			APIKey:     "test-immich-key",
			LibraryMap: "media=lib-1:/mnt/media",
		},
	})
	svc.PollInterval = 10 * time.Millisecond
	svc.MaxWait = 200 * time.Millisecond

	require.NoError(t, svc.BeforeMove(ctx, st.ID, "personA/trip/IMG_001.jpg", "personA/archive/IMG_001.jpg", 42, drv))
	svc.AfterMove(ctx, st.ID, "personA/trip/IMG_001.jpg", "personA/archive/IMG_001.jpg", 42, "")
	svc.DrainOnce(ctx)

	dlq, err := store.ListImmichBridgeJobsByStatus(ctx, model.ImmichJobDeadLetter, 10)
	require.NoError(t, err)
	require.Len(t, dlq, 1)
	assert.Equal(t, "checksum_mismatch", dlq[0].LastError)

	mock.mu.Lock()
	defer mock.mu.Unlock()
	assert.Empty(t, mock.updatedAsset)
	assert.Empty(t, mock.albumAdds)
}

func TestImmichBridge_ScanTimeoutDeadLettersAndFailOpen(t *testing.T) {
	ctx := context.Background()
	_, store := testutil.NewTestDB(t)
	st, err := store.CreateStorage(ctx, &model.Storage{
		Name:       "media",
		Driver:     "local",
		MountPath:  "media",
		ConfigJSON: json.RawMessage(`{"path":"` + t.TempDir() + `"}`),
		Enabled:    true,
	})
	require.NoError(t, err)

	mock := &mockImmich{
		postMoveShow: false, // asset never appears
		failLookup:   true,  // pre-move fails -> must fail open
	}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	svc := immichbridge.NewService(store, &config.Config{
		Immich: config.ImmichConfig{
			Enabled:    true,
			APIURL:     srv.URL,
			APIKey:     "test-immich-key",
			LibraryMap: "media=lib-1:/mnt/media",
		},
	})
	svc.PollInterval = 10 * time.Millisecond
	svc.MaxWait = 40 * time.Millisecond

	// Fail-open on pre-move error
	require.NoError(t, svc.BeforeMove(ctx, st.ID, "personA/trip/IMG_001.jpg", "personA/archive/IMG_001.jpg", 42, nil))
	svc.AfterMove(ctx, st.ID, "personA/trip/IMG_001.jpg", "personA/archive/IMG_001.jpg", 42, "")
	svc.DrainOnce(ctx)

	dlq, err := store.ListImmichBridgeJobsByStatus(ctx, model.ImmichJobDeadLetter, 10)
	require.NoError(t, err)
	require.Len(t, dlq, 1)
	assert.Equal(t, "scan_timeout", dlq[0].LastError)
	mock.mu.Lock()
	assert.GreaterOrEqual(t, mock.searchCalls, 2)
	mock.mu.Unlock()
}

func TestImmichBridge_WebhookAuthAndDedupeAndGrantSync(t *testing.T) {
	ctx := context.Background()
	_, store := testutil.NewTestDB(t)
	st, err := store.CreateStorage(ctx, &model.Storage{
		Name:       "media",
		Driver:     "local",
		MountPath:  "media",
		ConfigJSON: json.RawMessage(`{"path":"` + t.TempDir() + `"}`),
		Enabled:    true,
	})
	require.NoError(t, err)

	mock := &mockImmich{}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	secret := "super-secret-webhook-key"
	svc := immichbridge.NewService(store, &config.Config{
		Immich: config.ImmichConfig{
			Enabled:       true,
			APIURL:        srv.URL,
			APIKey:        "test-immich-key",
			LibraryMap:    "media=lib-1:/mnt/media",
			WebhookSecret: secret,
			SyncShares:    true,
		},
	})

	payload, _ := json.Marshal(immichbridge.WebhookPayload{
		EventID:   "evt-123",
		EventType: "move",
		StorageID: st.ID,
		UserID:    7,
		OldPath:   "personA/trip/IMG_001.jpg",
		NewPath:   "personA/archive/IMG_001.jpg",
	})
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	// 1. Missing/bad signature -> 401
	reqBad := httptest.NewRequest(http.MethodPost, "/api/integrations/immich/webhook", bytes.NewReader(payload))
	reqBad.Header.Set("X-Filex-Signature", "sha256=deadbeef")
	recBad := httptest.NewRecorder()
	svc.HandleWebhook(recBad, reqBad)
	assert.Equal(t, http.StatusUnauthorized, recBad.Code)

	// 2. Valid signature -> 202 Accepted
	req1 := httptest.NewRequest(http.MethodPost, "/api/integrations/immich/webhook", bytes.NewReader(payload))
	req1.Header.Set("X-Filex-Signature", sig)
	rec1 := httptest.NewRecorder()
	svc.HandleWebhook(rec1, req1)
	assert.Equal(t, http.StatusAccepted, rec1.Code)

	// 3. Duplicate delivery -> 200 OK, still only 1 queued job
	req2 := httptest.NewRequest(http.MethodPost, "/api/integrations/immich/webhook", bytes.NewReader(payload))
	req2.Header.Set("X-Filex-Signature", sig)
	rec2 := httptest.NewRecorder()
	svc.HandleWebhook(rec2, req2)
	assert.Equal(t, http.StatusOK, rec2.Code)
	assert.Contains(t, rec2.Body.String(), `"deduped":true`)

	queued, err := store.ListImmichBridgeJobsByStatus(ctx, model.ImmichJobQueued, 10)
	require.NoError(t, err)
	assert.Len(t, queued, 1)

	// 4. Optional grant sync -> maps email to Immich user & calls PUT /api/albums/{id}/users
	svc.SyncGrantChange(ctx, st.ID, "personA/archive", "alice@example.com", "editor", false)
	mock.mu.Lock()
	defer mock.mu.Unlock()
	assert.Equal(t, []map[string]string{{"userId": "immich-u-1", "role": "editor"}}, mock.albumUsers["alb-folder"])
}
