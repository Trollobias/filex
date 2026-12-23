-- +goose Up
-- Option 1 Snapshot & Replay queue for filex <-> Immich External Library bridge.
CREATE TABLE IF NOT EXISTS immich_bridge_jobs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key      TEXT NOT NULL DEFAULT '',
    event_type      TEXT NOT NULL,
    storage_id      INTEGER NOT NULL,
    user_id         INTEGER NOT NULL DEFAULT 0,
    old_rel         TEXT NOT NULL,
    new_rel         TEXT NOT NULL,
    library_id      TEXT NOT NULL,
    old_immich_path TEXT NOT NULL,
    new_immich_path TEXT NOT NULL,
    sha1            TEXT NOT NULL DEFAULT '',
    file_size       INTEGER NOT NULL DEFAULT 0,
    old_asset_id    TEXT NOT NULL DEFAULT '',
    snapshot_json   TEXT NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'snapshotted',
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_immich_bridge_jobs_status ON immich_bridge_jobs(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_immich_bridge_jobs_dedupe ON immich_bridge_jobs(dedupe_key);

-- +goose Down
DROP TABLE IF EXISTS immich_bridge_jobs;
