package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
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
	"github.com/brf-tech/filex/backend/internal/auth"
	"github.com/brf-tech/filex/backend/internal/clientip"
	"github.com/brf-tech/filex/backend/internal/filebody"
	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/pathkey"
	"github.com/brf-tech/filex/backend/internal/perm"
	"github.com/brf-tech/filex/backend/internal/secretbox"
	"github.com/brf-tech/filex/backend/internal/smbvault"
	"github.com/brf-tech/filex/backend/internal/storage"
	"github.com/brf-tech/filex/backend/internal/testutil/dbtest"
	"github.com/brf-tech/filex/backend/internal/thumb"
)

type secStubDriver struct {
	allowUser func(ctx context.Context, p string) bool
	body      string
}

func (d *secStubDriver) Name() string                               { return "smb" }
func (d *secStubDriver) Init(context.Context, map[string]any) error { return nil }
func (d *secStubDriver) List(ctx context.Context, dir string) ([]storage.Object, error) {
	if !d.allowUser(ctx, dir) {
		return nil, storage.ErrPermission
	}
	return []storage.Object{{Path: "personA/secret.txt", Name: "secret.txt", Kind: storage.KindFile, Size: int64(len(d.body)), Mime: "text/plain"}}, nil
}
func (d *secStubDriver) Stat(ctx context.Context, p string) (storage.Object, error) {
	if !d.allowUser(ctx, p) {
		return storage.Object{}, storage.ErrPermission
	}
	return storage.Object{Path: p, Name: filepath.Base(p), Kind: storage.KindFile, Size: int64(len(d.body)), Mime: "text/plain"}, nil
}
func (d *secStubDriver) Read(ctx context.Context, p string) (io.ReadCloser, error) {
	if !d.allowUser(ctx, p) {
		return nil, storage.ErrPermission
	}
	return io.NopCloser(strings.NewReader(d.body)), nil
}
func (d *secStubDriver) Write(context.Context, string, io.Reader, int64, string) error { return nil }
func (d *secStubDriver) Delete(context.Context, string) error                          { return nil }
func (d *secStubDriver) Move(context.Context, string, string) error                    { return nil }
func (d *secStubDriver) Copy(context.Context, string, string) error                    { return nil }
func (d *secStubDriver) Mkdir(context.Context, string) error                           { return nil }
func (d *secStubDriver) Capabilities() storage.Capabilities                            { return storage.Capabilities{Read: true, Write: true} }

func TestSecurityHardening_SMBIsolationThumbSearchAndNoStore(t *testing.T) {
	ctx := context.Background()
	_, store := dbtest.NewTestDB(t)

	alice, err := store.CreateUser(ctx, "alice@example.com", "h", model.RoleUser, "en", "UTC")
	require.NoError(t, err)
	bob, err := store.CreateUser(ctx, "bob@example.com", "h", model.RoleUser, "en", "UTC")
	require.NoError(t, err)

	st, err := store.CreateStorage(ctx, &model.Storage{
		Name:       "media",
		Driver:     "smb",
		ConfigJSON: json.RawMessage(`{"host":"nas.local","share":"media","per_user_auth":true}`),
		Enabled:    true,
	})
	require.NoError(t, err)

	node, err := store.CreateNode(ctx, &model.Node{
		StorageID:     st.ID,
		Path:          "personA/secret.txt",
		PathHash:      pathkey.Hash(st.ID, "personA/secret.txt"),
		Name:          "secret.txt",
		Type:          model.NodeTypeFile,
		Size:          11,
		TransferState: model.TransferStateStored,
	})
	require.NoError(t, err)

	// Stub SMB driver: only Alice may access personA/*.
	drv := &secStubDriver{
		body: "alice-bytes",
		allowUser: func(ctx context.Context, _ string) bool {
			u := auth.UserFrom(ctx)
			return u != nil && u.ID == alice.ID
		},
	}
	resolver := func(int64) (storage.Driver, error) { return drv, nil }
	cache := NewDirCache(time.Minute)
	aclRes := acl.New(store)

	// Write a fake cached thumbnail file for node.
	thumbDir := t.TempDir()
	pipe := thumb.New(store, thumbDir, thumb.Capabilities{Image: true})
	require.NoError(t, os.MkdirAll(filepath.Dir(pipe.CachePath(node.ID)), 0o755))
	require.NoError(t, os.WriteFile(pipe.CachePath(node.ID), []byte("jpeg"), 0o600))
	require.NoError(t, store.UpsertThumbnail(ctx, &model.Thumbnail{NodeID: node.ID, State: "ready", StorageKey: pipe.CachePath(node.ID)}))

	th := NewThumb(store, pipe)
	th.AttachACL(aclRes)
	th.StorageResolver = resolver
	th.DirCache = cache

	signer := thumb.NewSigner(store, time.Hour)
	th.AttachSigner(signer)
	signedURL := "/api/files/thumb/" + itoa64(node.ID) + "?" + signer.Query(node.ID)

	callThumb := func(u *model.User, target string) *httptest.ResponseRecorder {
		rctx := context.Background()
		if u != nil {
			rctx = auth.WithUser(rctx, u)
		}
		rctxChi := chi.NewRouteContext()
		rctxChi.URLParams.Add("id", itoa64(node.ID))
		req := httptest.NewRequest(http.MethodGet, target, nil).WithContext(context.WithValue(rctx, chi.RouteCtxKey, rctxChi))
		rec := httptest.NewRecorder()
		th.Serve(rec, req)
		return rec
	}

	// Signed URL MUST NOT bypass auth on per-user SMB storage.
	recAnon := callThumb(nil, signedURL)
	assert.Equal(t, http.StatusUnauthorized, recAnon.Code)

	// Bob is denied access to Alice's thumbnail even with a valid signed URL.
	recBob := callThumb(bob, signedURL)
	assert.Equal(t, http.StatusForbidden, recBob.Code)

	// Alice receives the thumbnail with Cache-Control: no-store.
	recAlice := callThumb(alice, signedURL)
	assert.Equal(t, http.StatusOK, recAlice.Code)
	assert.Equal(t, "no-store", recAlice.Header().Get("Cache-Control"))

	// perm.InvalidateFor must bump ACLVersion automatically.
	beforeVer := aclRes.ACLVersion()
	perm.InvalidateFor(ctx, alice.ID)
	assert.Greater(t, aclRes.ACLVersion(), beforeVer)

	// streamBody on per-user SMB: Bob gets 403, Alice gets attachment + nosniff + no-store.
	mh := NewManager(store, resolver)
	mh.AttachACL(aclRes)
	mh.AttachBody(filebody.New(nil, nil))
	mh.DirCache = cache

	recDlBob := httptest.NewRecorder()
	reqDlBob := httptest.NewRequest(http.MethodGet, "/api/files/download?path=media://personA/secret.txt", nil).WithContext(auth.WithUser(context.Background(), bob))
	mh.streamBody(recDlBob, reqDlBob, st, "personA/secret.txt", bodyMode{attachment: true})
	assert.Equal(t, http.StatusForbidden, recDlBob.Code)

	recDlAlice := httptest.NewRecorder()
	reqDlAlice := httptest.NewRequest(http.MethodGet, "/api/files/download?path=media://personA/secret.txt", nil).WithContext(auth.WithUser(context.Background(), alice))
	mh.streamBody(recDlAlice, reqDlAlice, st, "personA/secret.txt", bodyMode{attachment: true})
	assert.Equal(t, http.StatusOK, recDlAlice.Code)
	assert.Contains(t, recDlAlice.Header().Get("Content-Disposition"), "attachment")
	assert.Equal(t, "nosniff", recDlAlice.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "no-store", recDlAlice.Header().Get("Cache-Control"))
}

func TestSecurityHardening_OIDCFallback428AndCredentialNoStore(t *testing.T) {
	ctx := context.Background()
	_, store := dbtest.NewTestDB(t)
	carol, err := store.CreateUser(ctx, "carol@example.com", "h", model.RoleUser, "en", "UTC")
	require.NoError(t, err)

	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, 32))
	ring, err := secretbox.NewKeyRing("k1:"+key, "k1", "")
	require.NoError(t, err)
	sessions, err := smbvault.NewSessionCache()
	require.NoError(t, err)
	require.NoError(t, sessions.Put("oidc-tok", carol.ID, "carol", []byte("ignored"), smbvault.AuthMethodOIDC, time.Minute))
	res := smbvault.NewResolver(store, ring, sessions)

	_, rerr := res.Resolve(ctx, carol, "oidc-tok")
	require.ErrorIs(t, rerr, smbvault.ErrVaultRequired)

	rec428 := httptest.NewRecorder()
	writeStorageErr(rec428, httptest.NewRequest(http.MethodGet, "/", nil), "vfIndex", rerr)
	assert.Equal(t, http.StatusPreconditionRequired, rec428.Code)
	assert.Contains(t, rec428.Body.String(), "vault_required")

	// Credential endpoints MUST emit Cache-Control: no-store and omit secret bytes.
	cache := NewDirCache(time.Minute)
	ch := NewSMBCredentials(store, ring, nil, sessions, acl.New(store))
	ch.DirCache = cache

	putBody := `{"smb_username":"carol_smb","password":"ultra-secret-password"}`
	reqPut := httptest.NewRequest(http.MethodPut, "/api/auth/smb-credentials", strings.NewReader(putBody)).WithContext(auth.WithUser(ctx, carol))
	recPut := httptest.NewRecorder()
	ch.Put(recPut, reqPut)
	assert.Equal(t, http.StatusOK, recPut.Code)
	assert.Equal(t, "no-store", recPut.Header().Get("Cache-Control"))
	assert.Equal(t, "no-cache", recPut.Header().Get("Pragma"))
	assert.NotContains(t, recPut.Body.String(), "ultra-secret-password")

	reqGet := httptest.NewRequest(http.MethodGet, "/api/auth/smb-credentials", nil).WithContext(auth.WithUser(ctx, carol))
	recGet := httptest.NewRecorder()
	ch.Get(recGet, reqGet)
	assert.Equal(t, http.StatusOK, recGet.Code)
	assert.Equal(t, "no-store", recGet.Header().Get("Cache-Control"))
	assert.NotContains(t, recGet.Body.String(), "ultra-secret-password")
	assert.NotContains(t, recGet.Body.String(), "encrypted_dek")
	assert.NotContains(t, recGet.Body.String(), "ciphertext")
}

func TestSecurityHardening_ArchiveStreamingZipBombGuard(t *testing.T) {
	lr := &limitedCountingReader{
		r:     bytes.NewReader(bytes.Repeat([]byte("A"), 2048)),
		limit: 512,
	}
	_, err := io.Copy(io.Discard, lr)
	require.Error(t, err)
	assert.True(t, lr.exceeded)
}

func TestSecurityHardening_CookieSecureIgnoresUntrustedXFP(t *testing.T) {
	untrusted := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	untrusted.RemoteAddr = "203.0.113.99:44321"
	untrusted.Header.Set("X-Forwarded-Proto", "https")
	assert.False(t, clientip.PeerTrusted(untrusted))
	hHTTP := &Auth{PublicURL: "http://files.local"}
	assert.False(t, hHTTP.requestIsHTTPS(untrusted))

	hHTTPS := &Auth{PublicURL: "https://files.local"}
	assert.True(t, hHTTPS.requestIsHTTPS(untrusted))
}

func itoa64(v int64) string {
	return json.Number(string(appendInt(nil, v))).String()
}

func appendInt(dst []byte, v int64) []byte {
	if v == 0 {
		return append(dst, '0')
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return append(dst, buf[i:]...)
}
