# `filex` ↔ Immich External Library Bridge (Option 1: Snapshot & Replay)

This document records the Architecture Decision Records (ADRs), glossary, configuration reference, and operational guardrails for the `filex` ↔ Immich **Snapshot & Replay** bridge for read-only External Libraries (for example `/mnt/Server/medien:/mnt/media:ro`).

The bridge uses **only** the official Immich REST API (`IMMICH_API_URL` + `IMMICH_API_KEY`) and **never** connects to or mutates Immich's PostgreSQL database directly.

---

## Architecture Decision Records (ADRs)

### ADR-001: In-Process Bridge Topology & Hook Boundary
- **Status:** Accepted
- **Context:** Immich External Libraries treat a moved/renamed file as a delete + new upload if the filesystem watcher or a blind scan runs, losing DB-only metadata (`albums`, `description`, `isFavorite`, `isArchived`, `tags`). A pure post-move webhook cannot read the old asset's metadata before Immich's watcher/scan removes it.
- **Decision:** Host the bridge **in-process inside `filex`**:
  1. A **synchronous pre-move hook** runs right before `filex` executes a move/rename on a mapped storage, querying Immich by `originalPath` and persisting a snapshot row to `filex`'s local SQLite queue (`immich_bridge_jobs`).
  2. A **background async worker** triggers `POST /api/libraries/{id}/scan`, polls Immich until the new asset appears, verifies the match, and replays metadata (`PUT /api/assets/{id}`) and album memberships (`PUT /api/albums/{album_id}/assets`).
  3. An **optional HMAC-SHA256 signed webhook endpoint** (`POST /api/integrations/immich/webhook`, authenticated with `X-Filex-Signature` / `FILEX_IMMICH_WEBHOOK_SECRET`) accepts external/manual move notifications using the same idempotent snapshot/replay pipeline.

### ADR-002: Fail-Open Pre-Move Snapshot with Short Timeout
- **Status:** Accepted
- **Context:** Immich may be restarting, upgrading, or temporarily unreachable over the network when a user moves or renames files in `filex`.
- **Decision:** Pre-move snapshot calls use a short bounded HTTP timeout (default `3s`, configurable via `FILEX_IMMICH_TIMEOUT_S`). If Immich is unreachable or times out, `filex` logs a structured warning and **proceeds with the file move** (fail-open) so storage operations are never blocked by Immich availability.

### ADR-003: Explicit Library Mapping & Multi-User Security Boundary
- **Status:** Accepted
- **Context:** TrueNAS deployments host multiple users and datasets under `/mnt/media`, while `filex` enforces RBAC, per-folder ACL grants, and per-user SMB vault sessions.
- **Decision:**
  - Map storages explicitly via `FILEX_IMMICH_LIBRARY_MAP` (`<storage_id_or_name>[/<subpath>]=<immich_library_id>:<immich_mount_prefix>`). Unmapped storages/paths are ignored.
  - Authenticate to Immich with a single scoped `IMMICH_API_KEY` from a `0600` env file (never persisted in DB settings or logged).
  - Enforce all `filex` RBAC, ACL, and per-user SMB vault checks **before** any pre-move snapshot, post-move replay, or grant-sync hook fires.

### ADR-004: On-Demand SHA-1 Computation & Strict Asset Matching
- **Status:** Accepted
- **Context:** Immich indexes each asset's SHA-1 digest (`checksum`). Relying on path alone risks replaying metadata onto the wrong file if a different file was placed at the destination.
- **Decision:**
  - If `filex` does not already have a cached SHA-1 for the source file, compute SHA-1 on-demand before the move (up to `FILEX_IMMICH_MAX_HASH_MB`, default `512` MiB).
  - During post-scan lookup, require **both** `new_immich_path` and `sha1` to match when a SHA-1 was captured (falling back to `new_immich_path` + `size` only when SHA-1 was skipped due to size cap or unavailable).
  - On checksum mismatch or scan timeout after retries, transition the job to `dead_letter` with a clear warning log and never overwrite unrelated assets.

### ADR-005: Opt-In Folder-to-Album & Share/Grant Sync
- **Status:** Accepted
- **Context:** Automatically creating albums or sharing them in Immich for every folder or `filex` grant can surprise users or expose albums if emails differ.
- **Decision:**
  - Both features are **disabled by default** (`FILEX_IMMICH_SYNC_ALBUMS=false`, `FILEX_IMMICH_SYNC_SHARES=false`).
  - When `FILEX_IMMICH_SYNC_ALBUMS=true`, moved/copied assets are added to an Immich album named after their parent folder path.
  - When `FILEX_IMMICH_SYNC_SHARES=true`, `filex` Folder access grant changes map the target `filex` user's email to an Immich user ID via `GET /api/users` and sync album membership via `PUT /api/albums/{id}/users`.

### ADR-006: Operational Guardrails (Watcher Disabled, Secrets Hygiene)
- **Status:** Accepted
- **Decision:**
  1. **Disable Immich's built-in External Library watcher** on any library bridged with `filex`. Leaving the watcher enabled causes Immich to scan mid-move and race `filex`'s pre-move snapshot.
  2. Store `IMMICH_API_URL`, `IMMICH_API_KEY`, and `FILEX_IMMICH_WEBHOOK_SECRET` only in `0600` environment files; redact headers/secrets from all `slog` output.
  3. Never touch Immich's PostgreSQL database directly.

---

## Glossary

| Term | Meaning |
|---|---|
| **External Library** | An Immich library pointing at a read-only bind mount (e.g. `/mnt/media:ro`) managed outside Immich by `filex`. |
| **Pre-Move Snapshot** | Synchronous `filex` hook that queries Immich by `originalPath` before a move/rename and saves DB-only metadata (`albumIds`, `description`, `isFavorite`, `isArchived`, `tags`) locally. |
| **Rescan & Replay** | Async worker step that triggers `POST /api/libraries/{id}/scan`, polls for the moved asset at `newPath`, verifies SHA-1, and replays snapshotted metadata and album memberships. |
| **Dead-Letter Queue (DLQ)** | Terminal `dead_letter` state in `immich_bridge_jobs` for jobs that exhaust scan retries or fail SHA-1 verification, preserving the snapshot for manual inspection. |
| **Library Mapping** | Explicit `FILEX_IMMICH_LIBRARY_MAP` rule translating a `filex` `(storage, relative_path)` to an Immich `(library_id, container_path)`. |
| **SHA-1 Checksum Match** | Verification that the post-move asset indexed by Immich has the exact same SHA-1 digest as the pre-move file. |
| **Fail-Open Guard** | Policy ensuring `filex` file moves still succeed if Immich is unreachable or times out during the pre-move snapshot. |
| **Webhook HMAC** | `HMAC-SHA256` signature (`X-Filex-Signature: sha256=<hex>`) protecting `/api/integrations/immich/webhook` against unauthorized or replayed calls. |

---

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `FILEX_IMMICH_ENABLED` | `false` | Enable the in-process Immich Snapshot & Replay bridge. |
| `IMMICH_API_URL` | `""` | Base URL of the Immich server (e.g. `http://immich-server:2283`). |
| `IMMICH_API_KEY` | `""` | Scoped Immich API key (`x-api-key` header). Keep in `0600` env file. |
| `FILEX_IMMICH_LIBRARY_MAP` | `""` | Comma-separated mappings: `storage[/subpath]=<immich_library_id>:<immich_mount_prefix>` (e.g. `media=/mnt/media` or `1=lib-uuid:/mnt/media`). |
| `FILEX_IMMICH_WEBHOOK_SECRET` | `""` | Shared secret for HMAC-SHA256 signing/verifying `POST /api/integrations/immich/webhook`. |
| `FILEX_IMMICH_TIMEOUT_S` | `3` | Timeout in seconds for pre-move snapshot HTTP calls (fail-open). |
| `FILEX_IMMICH_SCAN_POLL_INTERVAL_S` | `2` | Initial poll interval (with backoff) while waiting for Immich scan completion. |
| `FILEX_IMMICH_SCAN_MAX_WAIT_S` | `120` | Max seconds to wait/retry for a post-move asset to appear before dead-lettering. |
| `FILEX_IMMICH_MAX_HASH_MB` | `512` | Max file size (MiB) for on-demand pre-move SHA-1 computation (`0` disables hashing). |
| `FILEX_IMMICH_SYNC_ALBUMS` | `false` | Opt-in: mirror parent folder names into Immich albums. |
| `FILEX_IMMICH_SYNC_SHARES` | `false` | Opt-in: sync `filex` Folder access grants to Immich album users (`PUT /api/albums/{id}/users`). |
