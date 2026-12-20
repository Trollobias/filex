package smb

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/hirochachacha/go-smb2"

	"github.com/brf-tech/filex/backend/internal/storage"
	"github.com/brf-tech/filex/backend/internal/storage/stall"
)

func newTestSession(t *testing.T) *session {
	t.Helper()
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})
	act, _ := stall.Track(c1)
	return &session{
		act: act,
	}
}

func TestPoolKeyIsolationAndEviction(t *testing.T) {
	p := NewPool(time.Minute, 16)
	ctx := context.Background()

	dials := 0
	dial := func(context.Context) (*session, error) {
		dials++
		return newTestSession(t), nil
	}

	kA1 := PoolKey{StorageID: 1, UserID: 10, EffectiveSMBUsername: "alice", CredentialGeneration: 1}
	kB1 := PoolKey{StorageID: 1, UserID: 20, EffectiveSMBUsername: "bob", CredentialGeneration: 1}
	kA2 := PoolKey{StorageID: 1, UserID: 10, EffectiveSMBUsername: "alice", CredentialGeneration: 2}
	kAOtherStorage := PoolKey{StorageID: 2, UserID: 10, EffectiveSMBUsername: "alice", CredentialGeneration: 1}

	sA1, err := p.Current(ctx, kA1, dial)
	if err != nil {
		t.Fatalf("Current kA1: %v", err)
	}
	sA1Again, err := p.Current(ctx, kA1, dial)
	if err != nil {
		t.Fatalf("Current kA1 again: %v", err)
	}
	if sA1 != sA1Again {
		t.Fatalf("expected same session reused for identical PoolKey")
	}

	sB1, err := p.Current(ctx, kB1, dial)
	if err != nil {
		t.Fatalf("Current kB1: %v", err)
	}
	sA2, err := p.Current(ctx, kA2, dial)
	if err != nil {
		t.Fatalf("Current kA2: %v", err)
	}
	sAOther, err := p.Current(ctx, kAOtherStorage, dial)
	if err != nil {
		t.Fatalf("Current kAOtherStorage: %v", err)
	}

	if sA1 == sB1 || sA1 == sA2 || sA1 == sAOther || sB1 == sA2 {
		t.Fatalf("sessions must be strictly isolated per (storage_id, user_id, effective_smb_username, credential_generation)")
	}
	if dials != 4 {
		t.Fatalf("expected 4 distinct dials, got %d", dials)
	}

	// Evicting user 10 removes all of alice's sessions across storages and generations, leaving bob intact.
	evicted := p.EvictUser(10)
	if evicted != 3 {
		t.Fatalf("expected 3 evicted sessions for user 10, got %d", evicted)
	}
	if !sA1.dead.Load() || !sA2.dead.Load() || !sAOther.dead.Load() {
		t.Fatalf("expected alice sessions closed on EvictUser")
	}
	if sB1.dead.Load() {
		t.Fatalf("bob session must stay open when alice is evicted")
	}

	// Evicting storage 1 closes bob's session.
	if n := p.EvictStorage(1); n != 1 {
		t.Fatalf("expected 1 evicted session for storage 1, got %d", n)
	}
	if !sB1.dead.Load() {
		t.Fatalf("expected bob session closed on EvictStorage")
	}
}

func TestMapErrAccessDeniedVsReadOnly(t *testing.T) {
	denied := &smb2.ResponseError{Code: statusAccessDenied}
	if got := mapErr(denied); !errors.Is(got, storage.ErrPermission) {
		t.Fatalf("STATUS_ACCESS_DENIED must map to ErrPermission, got %v", got)
	}
	if got := mapErr(os.ErrPermission); !errors.Is(got, storage.ErrPermission) {
		t.Fatalf("os.ErrPermission must map to ErrPermission, got %v", got)
	}
	if got := mapErr(errors.New("share returned ACCESS_DENIED")); !errors.Is(got, storage.ErrPermission) {
		t.Fatalf("ACCESS_DENIED text must map to ErrPermission, got %v", got)
	}
	if got := mapErr(errors.New("STATUS_CANNOT_DELETE")); !errors.Is(got, storage.ErrReadOnly) {
		t.Fatalf("CANNOT_DELETE should remain ErrReadOnly, got %v", got)
	}
}

func TestPerUserSMBShareRootAllowed(t *testing.T) {
	if err := storage.ValidateNonRootPath("smb", map[string]any{"per_user_auth": true, "root": ""}); err != nil {
		t.Fatalf("per_user_auth SMB must allow share root, got %v", err)
	}
	if err := storage.ValidateNonRootPath("smb", map[string]any{"per_user_auth": false, "root": ""}); err == nil {
		t.Fatalf("non-per-user SMB should still reject empty root")
	}
}

func TestSessionKnownDirsCacheAndInvalidation(t *testing.T) {
	s := newTestSession(t)
	if s.hasKnownDir(`media\alice`) {
		t.Fatalf("unexpected cache hit on empty map")
	}
	s.rememberDir(`media\alice`)
	s.rememberDir(`media\alice\photos`)
	s.rememberDir(`media\bob`)
	if !s.hasKnownDir(`media\alice`) || !s.hasKnownDir(`media\alice\photos`) {
		t.Fatalf("expected remembered dirs to hit")
	}
	s.forgetDir(`media\alice`)
	if s.hasKnownDir(`media\alice`) || s.hasKnownDir(`media\alice\photos`) {
		t.Fatalf("expected alice subtree invalidated by forgetDir")
	}
	if !s.hasKnownDir(`media\bob`) {
		t.Fatalf("unrelated dir must remain cached")
	}
}
