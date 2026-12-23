-- +goose Up
-- Option 1 Snapshot & Replay queue for filex <-> Immich External Library bridge.
CREATE TABLE IF NOT EXISTS immich_bridge_jobs (
    id              BIGSERIAL PRIMARY KEY,
    dedupe_key      VARCHAR(128) NOT NULL DEFAULT '',
    event_type      VARCHAR(32) NOT NULL,
    storage_id      BIGINT NOT NULL,
    user_id         BIGINT NOT NULL DEFAULT 0,
    old_rel         TEXT NOT NULL,
    new_rel         TEXT NOT NULL,
    library_id      VARCHAR(128) NOT NULL,
    old_immich_path TEXT NOT NULL,
    new_immich_path TEXT NOT NULL,
    sha1            VARCHAR(128) NOT NULL DEFAULT '',
    file_size       BIGINT NOT NULL DEFAULT 0,
    old_asset_id    VARCHAR(128) NOT NULL DEFAULT '',
    snapshot_json   TEXT NOT NULL DEFAULT '{}',
    status          VARCHAR(32) NOT NULL DEFAULT 'snapshotted',
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_immich_bridge_jobs_status ON immich_bridge_jobs(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_immich_bridge_jobs_dedupe ON immich_bridge_jobs(dedupe_key);

-- +goose Down
DROP TABLE IF EXISTS immich_bridge_jobs;
