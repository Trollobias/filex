package writehook

import (
	"context"

	"github.com/brf-tech/filex/backend/internal/auth"
	"github.com/brf-tech/filex/backend/internal/storage"
)

// ImmichBeforeMoveFunc captures a pre-move snapshot before a move/rename takes
// effect. Must be fail-open (never block filex moves if Immich is unreachable).
type ImmichBeforeMoveFunc func(ctx context.Context, storageID int64, oldRel, newRel string, userID int64, drv storage.Driver) error

// ImmichAfterTransferFunc notifies the bridge after a move/rename or copy finishes.
type ImmichAfterTransferFunc func(ctx context.Context, storageID int64, oldRel, newRel string, userID int64, sha1Hex string)

// ImmichGrantChangedFunc notifies the bridge when a folder grant is created/updated/deleted.
type ImmichGrantChangedFunc func(ctx context.Context, storageID int64, rel, userEmail, level string, removed bool)

var (
	immichBeforeMove ImmichBeforeMoveFunc
	immichAfterMove  ImmichAfterTransferFunc
	immichAfterCopy  ImmichAfterTransferFunc
	immichOnGrant    ImmichGrantChangedFunc
)

// ConfigureImmich installs the process-wide Immich Snapshot & Replay hooks.
func ConfigureImmich(
	beforeMove ImmichBeforeMoveFunc,
	afterMove ImmichAfterTransferFunc,
	afterCopy ImmichAfterTransferFunc,
	onGrant ImmichGrantChangedFunc,
) {
	immichBeforeMove = beforeMove
	immichAfterMove = afterMove
	immichAfterCopy = afterCopy
	immichOnGrant = onGrant
}

// BeforeMove runs the pre-move snapshot hook if configured.
func BeforeMove(ctx context.Context, storageID int64, oldRel, newRel string, drv storage.Driver) error {
	if immichBeforeMove == nil {
		return nil
	}
	var uid int64
	if u := auth.UserFrom(ctx); u != nil {
		uid = u.ID
	}
	return immichBeforeMove(ctx, storageID, oldRel, newRel, uid, drv)
}

func notifyImmichMoved(ctx context.Context, storageID int64, oldPath, newPath string) {
	if immichAfterMove == nil {
		return
	}
	var uid int64
	if u := auth.UserFrom(ctx); u != nil {
		uid = u.ID
	}
	immichAfterMove(ctx, storageID, oldPath, newPath, uid, "")
}

// OnFileCopied notifies the bridge after a file copy completes.
func OnFileCopied(ctx context.Context, storageID int64, oldPath, newPath string) {
	if immichAfterCopy == nil {
		return
	}
	var uid int64
	if u := auth.UserFrom(ctx); u != nil {
		uid = u.ID
	}
	immichAfterCopy(ctx, storageID, oldPath, newPath, uid, "")
}

// OnGrantChanged notifies the bridge when a folder grant is created or removed.
func OnGrantChanged(ctx context.Context, storageID int64, rel, userEmail, level string, removed bool) {
	if immichOnGrant == nil {
		return
	}
	immichOnGrant(ctx, storageID, rel, userEmail, level, removed)
}
