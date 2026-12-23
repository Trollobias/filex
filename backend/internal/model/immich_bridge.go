package model

import "time"

// ImmichBridgeJobStatus tracks a Snapshot & Replay job through its lifecycle.
const (
	ImmichJobSnapshotted = "snapshotted"
	ImmichJobQueued      = "queued"
	ImmichJobCompleted   = "completed"
	ImmichJobDeadLetter  = "dead_letter"
)

// ImmichBridgeJob persists a pre-move Immich asset snapshot and post-move
// rescan/replay state in filex's own database.
type ImmichBridgeJob struct {
	ID            int64     `json:"id"`
	DedupeKey     string    `json:"dedupe_key"`
	EventType     string    `json:"event_type"`
	StorageID     int64     `json:"storage_id"`
	UserID        int64     `json:"user_id"`
	OldRel        string    `json:"old_rel"`
	NewRel        string    `json:"new_rel"`
	LibraryID     string    `json:"library_id"`
	OldImmichPath string    `json:"old_immich_path"`
	NewImmichPath string    `json:"new_immich_path"`
	SHA1          string    `json:"sha1"`
	FileSize      int64     `json:"file_size"`
	OldAssetID    string    `json:"old_asset_id"`
	SnapshotJSON  string    `json:"snapshot_json"`
	Status        string    `json:"status"`
	Attempts      int       `json:"attempts"`
	LastError     string    `json:"last_error"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}
