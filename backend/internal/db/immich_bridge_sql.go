package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/brf-tech/filex/backend/internal/model"
)

// ImmichBridgeSQL implements the immich_bridge_jobs methods on Store
// (migration 00153), written once for SQLite, MySQL, and Postgres.
type ImmichBridgeSQL struct {
	Pool         *sql.DB
	Placeholders func(q string) string
}

func (p *ImmichBridgeSQL) q(query string) string { return rebind(p.Placeholders, query) }

const immichJobCols = `id, dedupe_key, event_type, storage_id, user_id, old_rel, new_rel,
	library_id, old_immich_path, new_immich_path, sha1, file_size, old_asset_id,
	snapshot_json, status, attempts, last_error, created_at, updated_at`

func scanImmichBridgeJob(row interface{ Scan(dst ...any) error }) (*model.ImmichBridgeJob, error) {
	j := &model.ImmichBridgeJob{}
	var created, updated int64
	if err := row.Scan(
		&j.ID,
		&j.DedupeKey,
		&j.EventType,
		&j.StorageID,
		&j.UserID,
		&j.OldRel,
		&j.NewRel,
		&j.LibraryID,
		&j.OldImmichPath,
		&j.NewImmichPath,
		&j.SHA1,
		&j.FileSize,
		&j.OldAssetID,
		&j.SnapshotJSON,
		&j.Status,
		&j.Attempts,
		&j.LastError,
		&created,
		&updated,
	); err != nil {
		return nil, err
	}
	j.CreatedAt = time.Unix(created, 0).UTC()
	j.UpdatedAt = time.Unix(updated, 0).UTC()
	return j, nil
}

// CreateImmichBridgeJob inserts a new Snapshot & Replay job. If DedupeKey is
// non-empty and already exists, it returns the existing row without inserting.
func (p *ImmichBridgeSQL) CreateImmichBridgeJob(ctx context.Context, in *model.ImmichBridgeJob) (*model.ImmichBridgeJob, error) {
	if in == nil {
		return nil, errors.New("immich bridge job: nil")
	}
	if in.DedupeKey != "" {
		existing, err := p.GetImmichBridgeJobByDedupe(ctx, in.DedupeKey)
		if err == nil {
			return existing, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	now := time.Now().UTC().Unix()
	status := in.Status
	if status == "" {
		status = model.ImmichJobSnapshotted
	}
	snap := in.SnapshotJSON
	if snap == "" {
		snap = "{}"
	}
	conn := Conn(ctx, p.Pool)
	const insertQ = `INSERT INTO immich_bridge_jobs
		(dedupe_key, event_type, storage_id, user_id, old_rel, new_rel,
		 library_id, old_immich_path, new_immich_path, sha1, file_size,
		 old_asset_id, snapshot_json, status, attempts, last_error, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
	var id int64
	if p.Placeholders != nil {
		if err := conn.QueryRowContext(ctx, p.q(insertQ+` RETURNING id`),
			in.DedupeKey, in.EventType, in.StorageID, in.UserID, in.OldRel, in.NewRel,
			in.LibraryID, in.OldImmichPath, in.NewImmichPath, in.SHA1, in.FileSize,
			in.OldAssetID, snap, status, in.Attempts, in.LastError, now, now,
		).Scan(&id); err != nil {
			return nil, fmt.Errorf("insert immich_bridge_jobs: %w", err)
		}
	} else {
		res, err := conn.ExecContext(ctx, p.q(insertQ),
			in.DedupeKey, in.EventType, in.StorageID, in.UserID, in.OldRel, in.NewRel,
			in.LibraryID, in.OldImmichPath, in.NewImmichPath, in.SHA1, in.FileSize,
			in.OldAssetID, snap, status, in.Attempts, in.LastError, now, now,
		)
		if err != nil {
			return nil, fmt.Errorf("insert immich_bridge_jobs: %w", err)
		}
		id, _ = res.LastInsertId()
	}
	out := *in
	out.ID = id
	out.Status = status
	out.SnapshotJSON = snap
	out.CreatedAt = time.Unix(now, 0).UTC()
	out.UpdatedAt = time.Unix(now, 0).UTC()
	return &out, nil
}

// GetImmichBridgeJobByDedupe looks up a job by its idempotency key.
func (p *ImmichBridgeSQL) GetImmichBridgeJobByDedupe(ctx context.Context, dedupeKey string) (*model.ImmichBridgeJob, error) {
	return scanImmichBridgeJob(
		Conn(ctx, p.Pool).QueryRowContext(ctx,
			p.q(`SELECT `+immichJobCols+` FROM immich_bridge_jobs WHERE dedupe_key=? LIMIT 1`),
			dedupeKey,
		),
	)
}

// MarkLatestImmichSnapshotQueued promotes the most recent snapshotted job for
// (storage_id, old_rel, new_rel) to queued so the replay worker picks it up.
func (p *ImmichBridgeSQL) MarkLatestImmichSnapshotQueued(ctx context.Context, storageID int64, oldRel, newRel string) (int64, error) {
	now := time.Now().UTC().Unix()
	var id int64
	err := Conn(ctx, p.Pool).QueryRowContext(ctx,
		p.q(`SELECT id FROM immich_bridge_jobs
			WHERE storage_id=? AND old_rel=? AND new_rel=? AND status=?
			ORDER BY id DESC LIMIT 1`),
		storageID, oldRel, newRel, model.ImmichJobSnapshotted,
	).Scan(&id)
	if err != nil {
		return 0, err
	}
	if _, err := Conn(ctx, p.Pool).ExecContext(ctx,
		p.q(`UPDATE immich_bridge_jobs SET status=?, updated_at=? WHERE id=?`),
		model.ImmichJobQueued, now, id,
	); err != nil {
		return 0, fmt.Errorf("queue immich_bridge_jobs: %w", err)
	}
	return id, nil
}

// ListImmichBridgeJobsByStatus returns up to limit jobs matching status.
func (p *ImmichBridgeSQL) ListImmichBridgeJobsByStatus(ctx context.Context, status string, limit int) ([]*model.ImmichBridgeJob, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := Conn(ctx, p.Pool).QueryContext(ctx,
		p.q(`SELECT `+immichJobCols+` FROM immich_bridge_jobs WHERE status=? ORDER BY id ASC LIMIT ?`),
		status, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list immich_bridge_jobs: %w", err)
	}
	defer rows.Close()
	var out []*model.ImmichBridgeJob
	for rows.Next() {
		j, err := scanImmichBridgeJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// UpdateImmichBridgeJobStatus updates status, attempts, and last_error.
func (p *ImmichBridgeSQL) UpdateImmichBridgeJobStatus(ctx context.Context, id int64, status string, attempts int, lastError string) error {
	now := time.Now().UTC().Unix()
	if _, err := Conn(ctx, p.Pool).ExecContext(ctx,
		p.q(`UPDATE immich_bridge_jobs SET status=?, attempts=?, last_error=?, updated_at=? WHERE id=?`),
		status, attempts, lastError, now, id,
	); err != nil {
		return fmt.Errorf("update immich_bridge_jobs: %w", err)
	}
	return nil
}
