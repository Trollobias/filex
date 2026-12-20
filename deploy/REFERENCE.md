# filex Software & Architecture Reference

This document provides a complete technical reference for **filex v0.72.0** (hardened multi-user NAS & SMB edition), covering the Go backend, embedded Vue/TypeScript frontend, storage drivers, authentication and credential vaulting, caching and invalidation, logging redaction, upload/download pipelines, and the end-to-end request lifecycle.

---

## 1. System Architecture & Stack

### Backend (`backend/`)
- **Language & HTTP Router:** Go 1.26 (`cmd/filex/main.go`) using `go-chi/chi` (`internal/api/routes.go`).
- **Database (`internal/db/`):** SQLite by default (stored in `FILEX_DATA_DIR`, e.g. `/data/filex.db`), with optional PostgreSQL (`postgres`) and MySQL (`mysql`) backends via `FILEX_DB_DRIVER` and `FILEX_DB_DSN`.
- **Full-Text Search (`internal/search/`):** Embedded Bleve index stored in `FILEX_DATA_DIR` (configurable via `FILEX_SEARCH_ENABLED`, `FILEX_SEARCH_CONTENT`, `FILEX_SEARCH_MEMORY_PERCENT`).
- **Background Workers & Queue (`internal/queue/`, `internal/thumb/`, `internal/sync/`):** Bounded thumbnail worker pool (4-worker semaphore), directory sync/reconcile workers, and delete/trash sweepers.
- **CLI Subcommands (`cmd/filex/main.go`):** `serve`, `migrate`, `storage`, `doctor`, `settings`, and `admin` (`reset-password`, `random-password`).

### Frontend (`web/` & `packages/`)
- **Admin & Main UI (`web/`):** Vue 3 + TypeScript + Vite SPA compiled into `backend/embed/web` and `backend/embed/admin` and embedded directly into the Go binary via `go:embed`.
- **Shared Packages (`packages/`):**
  - `packages/core`: Upload batching (`uploadBatcher.ts`), chunked upload retry/backoff (`useUploadChunked.ts`), API client, and shared state primitives.
  - `packages/app-ui`, `packages/webcomponent`, `packages/react`: Embeddable UI components and SDK bindings.

---

## 2. Storage Drivers (`backend/internal/storage/drivers/`)

All storage backends implement the driver interface under `backend/internal/storage/` and are configured in `storages.config_json` (with secret fields encrypted at rest by `sealstore` when `FILEX_SECRET_KEY` is set):

| Driver | Sync Mode & Capabilities | Key Config & Behavior |
|---|---|---|
| `smb` | `poll` | **Primary multi-user NAS driver.** Default `port: 445`. `per_user_auth: true` unlocks shared root (`root` optional) and ignores static `user`/`password`. Caches `knownDirs` (30s TTL) per session; maps `STATUS_ACCESS_DENIED` (`0xC0000022`) to `ErrPermission` (`403`). Supports `sentinel_path` and `require_sentinel`. |
| `local` | `lazy` (`watch=true`) | **Host bind-mount driver.** Requires non-root `path`, keeps `follow_symlinks: false` by default, and supports `sentinel_path` and `require_sentinel`. When `require_sentinel: true` (or `sentinel_path` is set), `Init` skips `os.MkdirAll` and fails closed if the mount or sentinel file is missing. |
| `s3` | `poll` (`presign=true`, `disable_presign=true` supported) | S3-compatible object storage (`bucket`, `prefix`, `region`, `endpoint`, `access_key`, `secret_key`, `path_style`, `disable_presign`). |
| `webdav` | `poll` (`attempt_timeout_s` default `30`) | Remote WebDAV endpoints (`url`, `user`, `password`, `root`, `attempt_timeout_s`). |
| `sftp` | `poll` | SSH File Transfer (`host`, `port`, `user`, `password`/`private_key`/`key_path`, `root`, `known_hosts`/`host_key`; `insecure_skip_host_key` defaults to `false`). |
| `ftp` | `poll` | FTP/FTPS (`host`, `port`, `user`, `password`, `root`, `tls`, `passive`). |

### Common Scan, Lazy & Secret Schema Contract
- **Common `scan_fields`:** `scan_exclude` (glob patterns per line) and `catalogue_repair` (`automatic` | `warn`).
- **Local `lazy_fields`:** `lazy_fill` (`background` | `on_open`), `lazy_max_watches` (default `1024`), and `lazy_watch_ttl` (default `60`).
- **Sentinel guard fields (`local` & `smb`):** `sentinel_path` and `require_sentinel`.
- **Sealed & never-logged secret fields (`sealstore` + `WrapRedact`):**
  - `ftp`, `smb`, `webdav`: `password`
  - `s3`: `access_key`, `secret_key`
  - `sftp`: `password`, `private_key`

### ZFS & Mount Sentinel Guards
Before `local.Driver.Init`, polling sync (`poll.go`), lazy reconcile (`lazy.go`), folder rescan (`rescan.go`), delete (`vfDelete`), or trash purge (`purgeOne`) mutates state, `storage.CheckSentinel` verifies `sentinel_path` via `drv.Stat`. If the sentinel file is missing (for example, an encrypted ZFS dataset is locked or unmounted), the operation aborts immediately with `ErrSentinelMissing` (`HTTP 503 sentinel_missing`), preventing false tombstones or empty-directory creation.

---

## 3. Authentication, Credential Vaulting & SMB Pooling

### Login Drivers
Configured via `FILEX_AUTH_DRIVERS`: `local`, `ldap`, `oidc`, `proxyheader`, `pam`, `windows`. `FILEX_AUTH_RECOVERY_LOGIN=true` keeps local admin recovery login active even when `local` is omitted from `FILEX_AUTH_DRIVERS`.

### Two-Tier SMB Credential Resolution (`internal/smbvault/`)
When a user accesses a storage with `per_user_auth: true`, `smbvault.Resolver` resolves credentials in strict order—never falling back to an admin or static service account:
1. **Tier 1 — Envelope-Encrypted Vault (`user_smb_credentials`):**
   - Managed via `GET`/`PUT`/`DELETE /api/auth/smb-credentials` (responses carry `Cache-Control: no-store`).
   - `secretbox.SealEnvelope` generates a fresh 32-byte random DEK per record, encrypts the SMB password with `AES-256-GCM` bound to `AAD = "user_smb_credentials:<user_id>"`, wraps the DEK using the active KEK (`FILEX_SECRET_KEY_ACTIVE` in `FILEX_SECRET_KEYS`, or `FILEX_SECRET_KEY` as `kid="default"`), and zeroizes the plaintext DEK (`clear(dek)`).
2. **Tier 2 — Volatile Encrypted Session RAM (`SessionCache`):**
   - Populated at login **only** for `local` and `ldap` logins when no vault row exists.
   - Encrypted in RAM under an ephemeral 32-byte startup key.
   - Zeroized (`clear(nonce)`, `clear(ciphertext)`) on logout, session TTL expiry, user deletion, or server shutdown.
3. **Tier 3 — OIDC/SSO Hard Failure:**
   - `OIDCCallback` records `"oidc"` with a `nil` password. If an OIDC user has no stored vault entry, SMB operations fail closed with `HTTP 428 vault_required`.

### Startup Key Enforcement & `sealstore`
- `sealstore` wraps `db.Store` to seal/open `storages.config_json` secret fields (`AAD = "storages.config_json:<driver>:<key>"`), TOTP secrets, SMTP passwords, webhook secrets, and tenant OIDC secrets, upgrading legacy plaintext rows on startup (`SealAtRest`).
- Startup refuses to boot if no valid KEK is loaded and any of the following holds: `FILEX_REQUIRE_SECRET_KEY=true`, `FILEX_SMB_PER_USER=true`, any `user_smb_credentials` row exists, or any enabled storage uses `per_user_auth`.

### Isolated SMB Connection Pool (`drivers/smb/pool.go`)
- Pooled connections are keyed by `PoolKey{StorageID, UserID, EffectiveSMBUsername, CredentialGeneration}` (5-minute idle TTL, max 128 sessions).
- Updating or deleting vault credentials increments `credential_generation`, calls `Pool.EvictUser(userID)` to close existing SMB TCP sessions, and invalidates user caches.

---

## 4. Caching, ACL Isolation & Invalidation

### Partitioned RAM-Only `DirCache`
- Per-user SMB listings (`vfIndex`) bypass the shared `nodes` SQLite table and use an in-memory `DirCache` (15s TTL), never writing manifest files onto SMB shares.
- Cache keys include `(storage_id, user_id, cred_gen, acl_version, cache_version, path)`.
- `acl.Resolver.ACLVersion()` combines `aclVersion + perm.Generation()`, so any file grant change (`grants.go`), role/group edit (`perm.InvalidateFor`), or SMB credential change immediately invalidates cached listings.

### Downloads, Thumbnails & Search Filtering
- **Downloads & `filecache` (`streamBody`):** Enforces `checkSMBAccess` before reading cached files, blocks signed-URL bypass on per-user SMB storages, sets `Cache-Control: no-store`, and serves downloads with `Content-Disposition: attachment`.
- **Thumbnails (`Thumb.serve` / `dispatchThumb`):** Runs `Thumb.authorize` (`checkSMBAccess`) before serving cached JPEGs, caps eager listing hydration at 60 items, and bounds background generation with a 4-worker semaphore (`thumbDispatchSem`).
- **Search (`/api/files/search`):** Filters per-user SMB search hits through `checkSMBAccess`, dropping unauthorized or errored hits without leaking file existence or snippets.

---

## 5. Logging & Redaction (`internal/observability/redact.go`)

- `observability.WrapRedact` unconditionally wraps stderr `slog` handlers (text or JSON, controlled by `FILEX_LOG_LEVEL` and `FILEX_LOG_FORMAT`).
- Scrubs `Authorization`, `Cookie`, `Set-Cookie`, and `X-API-Key` headers, `Bearer` and `NTLM` tokens, URL/UNC `user:pass@` credentials, and secret key-value pairs before any log line is written.

---

## 6. Request Lifecycle, Upload & Download Pipelines

### HTTP Middleware Stack (`internal/api/routes.go`)
1. **Client IP & Proxy Trust (`clientip.FromRequest`):** Inspects the socket peer IP first. `X-Forwarded-For`, `X-Real-IP`, and `X-Forwarded-Proto` are ignored unless the peer IP matches `FILEX_TRUSTED_PROXIES`; `X-Forwarded-For` chains are walked right-to-left.
2. **Origin & CSRF Guard (`originguard`):** Validates `Sec-Fetch-Site` and `Origin` against `FILEX_PUBLIC_URL` and `FILEX_CORS_ALLOWED_ORIGINS`.
3. **Security Headers (`secheaders.Middleware`):** Strips `Server` and `X-Powered-By`, sets `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and baseline HTML CSP (`frame-ancestors 'self'; frame-src 'self'`).
4. **No-Store Default (`APINoStore`):** Sets `Cache-Control: no-store` on `/api/*` responses.
5. **Session & Token Auth:** Resolves `HttpOnly`, `SameSite=Lax` session cookies (`Secure` when `r.TLS != nil`, `FILEX_PUBLIC_URL` is `https://`, or `clientip.PeerTrusted(r) && X-Forwarded-Proto == https`) or bearer/API tokens.

### Upload Pipeline
- **Direct & Micro-Batched Multipart (`POST /api/uploads`, `vfUpload`):** `packages/core/src/lib/uploadBatcher.ts` groups small files into micro-batches (≤25 files / ≤8 MiB per batch) with bounded concurrency (`3`). Backend `vfUpload` caps multipart request bodies at `256 MiB` (`HTTP 413 upload_too_large`).
- **Chunked & Resumable Uploads (`PUT`/`POST /u/{ticket}`, `GET /api/files/upload/{id}`):** `useUploadChunked.ts` uses 8-attempt exponential jittered backoff (500ms–30s) to survive WireGuard/WAN drops, staging chunks in `FILEX_DATA_DIR` with TTL cleanup (`FILEX_UPLOAD_STAGING_TTL`).

### Download & Archive Pipeline
- **Single-File Reads (`GET /api/files/read`):** Streams through the user's isolated driver session or authorized `filecache`.
- **Archive Downloads (`POST /api/files/archive/download`, `GET /z/{ticket}`):** `archive.go` enforces entry-count and total-byte caps plus a streaming `limitedCountingReader` to block zip bombs with spoofed `UncompressedSize64` headers.
