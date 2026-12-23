package handlers_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/brf-tech/filex/backend/internal/acl"
	"github.com/brf-tech/filex/backend/internal/api/handlers"
	"github.com/brf-tech/filex/backend/internal/collabora"
	"github.com/brf-tech/filex/backend/internal/config"
	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/storage"
	"github.com/brf-tech/filex/backend/internal/storage/drivers/local"
	"github.com/brf-tech/filex/backend/internal/testutil"
)

func TestCollabora_WOPIEndToEnd(t *testing.T) {
	ctx := context.Background()
	_, store := testutil.NewTestDB(t)

	root := t.TempDir()
	docPath := filepath.Join(root, "notes.docx")
	require.NoError(t, os.WriteFile(docPath, []byte("initial-docx-bytes"), 0o600))

	st, err := store.CreateStorage(ctx, &model.Storage{
		Name:        "docs",
		Driver:      "local",
		MountPath:   "docs",
		ConfigJSON:  json.RawMessage(`{"path":"` + root + `"}`),
		Enabled:     true,
		RBACEnabled: true,
	})
	require.NoError(t, err)

	viewer, err := store.CreateUser(ctx, "viewer@local", "x", model.RoleViewer, "en", "")
	require.NoError(t, err)
	editor, err := store.CreateUser(ctx, "editor@local", "x", model.RoleUser, "en", "")
	require.NoError(t, err)

	_, err = store.CreateFileGrant(ctx, &model.FileGrant{
		StorageID:  st.ID,
		PathPrefix: "notes.docx",
		UserID:     viewer.ID,
		Level:      model.GrantViewer,
	})
	require.NoError(t, err)
	_, err = store.CreateFileGrant(ctx, &model.FileGrant{
		StorageID:  st.ID,
		PathPrefix: "notes.docx",
		UserID:     editor.ID,
		Level:      model.GrantEditor,
	})
	require.NoError(t, err)

	drv := &local.Driver{}
	require.NoError(t, drv.Init(ctx, map[string]any{"path": root}))
	resolver := func(id int64) (storage.Driver, error) {
		return drv, nil
	}

	cfg := config.Config{}
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.ExternalServices.Collabora.Enabled = true
	cfg.ExternalServices.Collabora.URL = "https://code.example"

	svc := collabora.NewService(store, cfg, resolver)
	aclRes := acl.New(store)
	svc.AttachACL(aclRes)

	h := handlers.NewCollabora(svc, store, resolver)
	h.AttachACL(aclRes)

	r := chi.NewRouter()
	r.Get("/wopi/files/{file_id}", h.CheckFileInfo)
	r.Post("/wopi/files/{file_id}", h.Lock)
	r.Get("/wopi/files/{file_id}/contents", h.GetFile)
	r.Post("/wopi/files/{file_id}/contents", h.PutFile)

	fid := collabora.EncodeFileID(st.ID, "notes.docx")

	// 1. Unsigned request -> 401
	req := httptest.NewRequest(http.MethodGet, "/wopi/files/"+fid, nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// 2. Viewer CheckFileInfo -> UserCanWrite: false
	viewerTok, err := svc.SignToken(collabora.TokenClaims{
		UserID: viewer.ID, StorageID: st.ID, Path: "notes.docx", CanWrite: false, Exp: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(t, err)
	req = httptest.NewRequest(http.MethodGet, "/wopi/files/"+fid+"?access_token="+viewerTok, nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var info map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &info))
	assert.Equal(t, "notes.docx", info["BaseFileName"])
	assert.Equal(t, false, info["UserCanWrite"])
	assert.Equal(t, true, info["UserCanNotWriteRelative"])

	// 3. Editor CheckFileInfo -> UserCanWrite: true
	editorTok, err := svc.SignToken(collabora.TokenClaims{
		UserID: editor.ID, StorageID: st.ID, Path: "notes.docx", CanWrite: true, Exp: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(t, err)
	req = httptest.NewRequest(http.MethodGet, "/wopi/files/"+fid+"?access_token="+editorTok, nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &info))
	assert.Equal(t, true, info["UserCanWrite"])

	// 4. GetFile
	req = httptest.NewRequest(http.MethodGet, "/wopi/files/"+fid+"/contents?access_token="+editorTok, nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "initial-docx-bytes", rec.Body.String())

	// 5. Lock -> RefreshLock -> PutFile (mismatch 409, match 200) -> Unlock
	req = httptest.NewRequest(http.MethodPost, "/wopi/files/"+fid+"?access_token="+editorTok, nil)
	req.Header.Set("X-WOPI-Override", "LOCK")
	req.Header.Set("X-WOPI-Lock", "lock-abc")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "lock-abc", rec.Header().Get("X-WOPI-Lock"))

	// Mismatched PutFile -> 409 Conflict
	req = httptest.NewRequest(http.MethodPost, "/wopi/files/"+fid+"/contents?access_token="+editorTok, strings.NewReader("updated-bytes"))
	req.Header.Set("X-WOPI-Lock", "wrong-lock")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Equal(t, "lock-abc", rec.Header().Get("X-WOPI-Lock"))

	// Matching PutFile -> 200 OK
	req = httptest.NewRequest(http.MethodPost, "/wopi/files/"+fid+"/contents?access_token="+editorTok, strings.NewReader("updated-bytes"))
	req.Header.Set("X-WOPI-Lock", "lock-abc")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	saved, err := os.ReadFile(docPath)
	require.NoError(t, err)
	assert.Equal(t, "updated-bytes", string(saved))

	// Unlock -> 200 OK
	req = httptest.NewRequest(http.MethodPost, "/wopi/files/"+fid+"?access_token="+editorTok, nil)
	req.Header.Set("X-WOPI-Override", "UNLOCK")
	req.Header.Set("X-WOPI-Lock", "lock-abc")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
}
