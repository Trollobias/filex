package sync

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/pathkey"
	"github.com/brf-tech/filex/backend/internal/storage"
	"github.com/brf-tech/filex/backend/internal/testutil/dbtest"
	"github.com/brf-tech/filex/backend/internal/trash"
)

type missingSentinelDriver struct {
	listCalls   int
	deleteCalls int
}

func (d *missingSentinelDriver) Name() string                               { return "sentinel-fake" }
func (d *missingSentinelDriver) Init(context.Context, map[string]any) error { return nil }
func (d *missingSentinelDriver) List(context.Context, string) ([]storage.Object, error) {
	d.listCalls++
	return nil, nil
}
func (d *missingSentinelDriver) Stat(_ context.Context, p string) (storage.Object, error) {
	if p == ".filex-mounted" {
		return storage.Object{}, storage.ErrNotFound
	}
	return storage.Object{Path: p, Kind: storage.KindFile}, nil
}
func (d *missingSentinelDriver) Read(context.Context, string) (io.ReadCloser, error) {
	return nil, storage.ErrUnsupported
}
func (d *missingSentinelDriver) Write(context.Context, string, io.Reader, int64, string) error {
	return nil
}
func (d *missingSentinelDriver) Delete(context.Context, string) error {
	d.deleteCalls++
	return nil
}
func (d *missingSentinelDriver) Move(context.Context, string, string) error { return nil }
func (d *missingSentinelDriver) Copy(context.Context, string, string) error { return nil }
func (d *missingSentinelDriver) Mkdir(context.Context, string) error        { return nil }
func (d *missingSentinelDriver) Capabilities() storage.Capabilities         { return storage.Capabilities{Read: true, Write: true, Delete: true} }

func TestSentinelGuardAbortsSyncLazyRescanAndTrashWithZeroTombstones(t *testing.T) {
	ctx := context.Background()
	_, store := dbtest.NewTestDB(t)

	cfgJSON, err := json.Marshal(map[string]any{
		"root":             "/mnt/encrypted-media",
		"sentinel_path":    ".filex-mounted",
		"require_sentinel": true,
	})
	require.NoError(t, err)

	st, err := store.CreateStorage(ctx, &model.Storage{
		Name:       "media",
		Driver:     "local",
		ConfigJSON: cfgJSON,
		Enabled:    true,
	})
	require.NoError(t, err)

	// Seed a live node and a soft-deleted node so any tombstone or trash purge is caught.
	live, err := store.CreateNode(ctx, &model.Node{
		StorageID:     st.ID,
		Path:          "personA/photo.jpg",
		PathHash:      pathkey.Hash(st.ID, "personA/photo.jpg"),
		Name:          "photo.jpg",
		Type:          model.NodeTypeFile,
		Size:          123,
		TransferState: model.TransferStateStored,
	})
	require.NoError(t, err)

	oldDel := time.Now().UTC().Add(-48 * time.Hour)
	trashed, err := store.CreateNode(ctx, &model.Node{
		StorageID:     st.ID,
		Path:          "personA/old.jpg",
		PathHash:      pathkey.Hash(st.ID, "personA/old.jpg"),
		Name:          "old.jpg",
		Type:          model.NodeTypeFile,
		Size:          456,
		StorageKey:    ".filex-trash/old.jpg",
		DeletedAt:     &oldDel,
		TransferState: model.TransferStateStored,
	})
	require.NoError(t, err)

	drv := &missingSentinelDriver{}
	sc := &storageSyncer{
		store:   store,
		storage: st,
		driver:  drv,
	}

	// 1. Full poll sync MUST abort before List and leave live node untouched.
	err = sc.run(ctx)
	require.Error(t, err)
	assert.True(t, errors.Is(err, storage.ErrSentinelMissing), "expected ErrSentinelMissing from storageSyncer.run, got %v", err)
	assert.Equal(t, 0, drv.listCalls, "storageSyncer.run must not walk when sentinel is missing")

	gotLive, err := store.GetNode(ctx, live.ID)
	require.NoError(t, err)
	assert.Nil(t, gotLive.DeletedAt, "live node must NOT be tombstoned when sentinel is missing")

	// 2. Folder rescan MUST abort before List.
	_, err = sc.rescanFolder(ctx, "personA")
	require.Error(t, err)
	assert.True(t, errors.Is(err, storage.ErrSentinelMissing), "expected ErrSentinelMissing from rescanFolder, got %v", err)
	assert.Equal(t, 0, drv.listCalls)

	// 3. Lazy reconcile MUST abort before List.
	lc := &lazyCatalogue{s: sc, running: map[string]*folderRun{}}
	_, err = lc.reconcile(ctx, "personA", reasonOpen)
	require.Error(t, err)
	assert.True(t, errors.Is(err, storage.ErrSentinelMissing), "expected ErrSentinelMissing from lazy reconcile, got %v", err)
	assert.Equal(t, 0, drv.listCalls)

	// 4. Trash purge/empty MUST abort and leave trashed node intact.
	trashSvc := trash.New(store, func(int64) (storage.Driver, error) { return drv, nil }, nil)
	res, err := trashSvc.EmptyOlderThan(ctx, 0, st.ID)
	require.NoError(t, err)
	assert.Equal(t, 0, res.Deleted, "trash purge must NOT delete when sentinel is missing")
	assert.Equal(t, 0, drv.deleteCalls)
	gotTrashed, err := store.GetNode(ctx, trashed.ID)
	require.NoError(t, err)
	assert.NotNil(t, gotTrashed, "trashed node row must remain intact when sentinel is missing")
}
