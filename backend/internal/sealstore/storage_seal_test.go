package sealstore

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/brf-tech/filex/backend/internal/model"
	"github.com/brf-tech/filex/backend/internal/secretbox"
	"github.com/brf-tech/filex/backend/internal/testutil/dbtest"
)

func TestStorageConfigJSONSealedAtRestAndUpgraded(t *testing.T) {
	ctx := context.Background()
	sqlDB, rawStore := dbtest.NewTestDB(t)

	box, err := secretbox.New("test-master-secret-key-material-32")
	require.NoError(t, err)
	store := New(rawStore, box)

	cfg := json.RawMessage(`{"host":"nas.local","share":"media","user":"svc","password":"super-smb-password"}`)
	created, err := store.CreateStorage(ctx, &model.Storage{
		Name:       "nas",
		Driver:     "smb",
		ConfigJSON: cfg,
		Enabled:    true,
	})
	require.NoError(t, err)

	// Caller receives opened secret back transparently.
	var opened map[string]any
	require.NoError(t, json.Unmarshal(created.ConfigJSON, &opened))
	assert.Equal(t, "super-smb-password", opened["password"])
	assert.Equal(t, "nas.local", opened["host"])

	// Raw DB row MUST NOT contain plaintext password.
	var rawJSON string
	require.NoError(t, sqlDB.QueryRowContext(ctx, "SELECT config_json FROM storages WHERE id = ?", created.ID).Scan(&rawJSON))
	assert.NotContains(t, rawJSON, "super-smb-password")
	var rawMap map[string]any
	require.NoError(t, json.Unmarshal([]byte(rawJSON), &rawMap))
	assert.True(t, secretbox.IsSealed(rawMap["password"].(string)), "password must be sealed in storages.config_json")
	assert.Equal(t, "nas.local", rawMap["host"], "non-secret fields remain readable")

	// Read back through sealstore opens the secret cleanly.
	got, err := store.GetStorage(ctx, created.ID)
	require.NoError(t, err)
	var gotMap map[string]any
	require.NoError(t, json.Unmarshal(got.ConfigJSON, &gotMap))
	assert.Equal(t, "super-smb-password", gotMap["password"])

	// Legacy plaintext row written directly to DB is upgraded by SealAtRest.
	legacy, err := rawStore.CreateStorage(ctx, &model.Storage{
		Name:       "legacy-s3",
		Driver:     "s3",
		ConfigJSON: json.RawMessage(`{"bucket":"b","secret_key":"legacy-s3-secret","access_key":"AKIA123"}`),
		Enabled:    true,
	})
	require.NoError(t, err)

	done, err := SealAtRest(ctx, sqlDB, "sqlite", box)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, done["storages.config_json"], 1)

	var upgraded string
	require.NoError(t, sqlDB.QueryRowContext(ctx, "SELECT config_json FROM storages WHERE id = ?", legacy.ID).Scan(&upgraded))
	assert.NotContains(t, upgraded, "legacy-s3-secret")
	assert.NotContains(t, upgraded, "AKIA123")
}
