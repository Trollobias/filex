package storage_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/brf-tech/filex/backend/internal/storage"
	"github.com/brf-tech/filex/backend/internal/storage/drivers/local"
)

type sentinelStubDriver struct {
	statErr error
}

func (s *sentinelStubDriver) Name() string                                          { return "stub" }
func (s *sentinelStubDriver) Init(context.Context, map[string]any) error            { return nil }
func (s *sentinelStubDriver) List(context.Context, string) ([]storage.Object, error) { return nil, nil }
func (s *sentinelStubDriver) Stat(context.Context, string) (storage.Object, error) {
	if s.statErr != nil {
		return storage.Object{}, s.statErr
	}
	return storage.Object{Path: ".filex-mounted", Kind: storage.KindFile}, nil
}
func (s *sentinelStubDriver) Read(context.Context, string) (io.ReadCloser, error)  { return nil, nil }
func (s *sentinelStubDriver) Write(context.Context, string, io.Reader, int64, string) error {
	return nil
}
func (s *sentinelStubDriver) Delete(context.Context, string) error                 { return nil }
func (s *sentinelStubDriver) Move(context.Context, string, string) error           { return nil }
func (s *sentinelStubDriver) Copy(context.Context, string, string) error           { return nil }
func (s *sentinelStubDriver) Mkdir(context.Context, string) error                  { return nil }
func (s *sentinelStubDriver) Capabilities() storage.Capabilities                   { return storage.Capabilities{} }

func TestCheckSentinel(t *testing.T) {
	ctx := context.Background()

	// Disabled when neither require_sentinel nor sentinel_path is set.
	if err := storage.CheckSentinel(ctx, nil, storage.SentinelConfig{}); err != nil {
		t.Fatalf("expected nil when sentinel disabled, got %v", err)
	}

	// require_sentinel without sentinel_path must fail closed.
	if err := storage.CheckSentinel(ctx, &sentinelStubDriver{}, storage.SentinelConfig{RequireSentinel: true}); !errors.Is(err, storage.ErrSentinelMissing) {
		t.Fatalf("expected ErrSentinelMissing when path empty, got %v", err)
	}

	// Missing sentinel file fails closed.
	err := storage.CheckSentinel(ctx, &sentinelStubDriver{statErr: storage.ErrNotFound}, storage.SentinelConfig{
		SentinelPath:    ".filex-mounted",
		RequireSentinel: true,
	})
	if !errors.Is(err, storage.ErrSentinelMissing) {
		t.Fatalf("expected ErrSentinelMissing on stat error, got %v", err)
	}

	// Present sentinel passes.
	if err := storage.CheckSentinel(ctx, &sentinelStubDriver{}, storage.SentinelConfig{
		SentinelPath:    ".filex-mounted",
		RequireSentinel: true,
	}); err != nil {
		t.Fatalf("expected pass when sentinel present, got %v", err)
	}
}

func TestLocalDriverInitRefusesMkdirAllWithSentinel(t *testing.T) {
	base := t.TempDir()
	missingMount := filepath.Join(base, "unmounted-zfs-dataset")

	drv := &local.Driver{}
	err := drv.Init(context.Background(), map[string]any{
		"root":             missingMount,
		"sentinel_path":    ".filex-mounted",
		"require_sentinel": true,
	})
	if !errors.Is(err, storage.ErrSentinelMissing) {
		t.Fatalf("expected ErrSentinelMissing on unmounted root, got %v", err)
	}
	if _, statErr := os.Stat(missingMount); !os.IsNotExist(statErr) {
		t.Fatalf("local.Driver.Init must NOT MkdirAll when sentinel guard is enabled; statErr=%v", statErr)
	}

	// Once mounted with sentinel present, Init succeeds.
	if mkErr := os.MkdirAll(missingMount, 0o755); mkErr != nil {
		t.Fatalf("mkdir: %v", mkErr)
	}
	if wrErr := os.WriteFile(filepath.Join(missingMount, ".filex-mounted"), []byte("ok"), 0o600); wrErr != nil {
		t.Fatalf("write sentinel: %v", wrErr)
	}
	if err := drv.Init(context.Background(), map[string]any{
		"root":             missingMount,
		"sentinel_path":    ".filex-mounted",
		"require_sentinel": true,
	}); err != nil {
		t.Fatalf("expected Init to succeed with sentinel present, got %v", err)
	}
}
