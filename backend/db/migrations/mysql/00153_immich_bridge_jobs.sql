-- +goose Up
-- Option 1 Snapshot & Replay queue for filex <-> Immich External Library bridge.
CREATE TABLE IF NOT EXISTS immich_bridge_jobs (
    id              BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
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
    snapshot_json   TEXT NOT NULL,
    status          VARCHAR(32) NOT NULL DEFAULT 'snapshotted',
    attempts        INT NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL,
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL,
    INDEX idx_immich_bridge_jobs_status (status, updated_at),
    INDEX idx_immich_bridge_jobs_dedupe (dedupe_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE IF EXISTS immich_bridge_jobs;
