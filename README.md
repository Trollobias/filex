# filex (TrueNAS Multi-User SMB Hardened Fork — v0.72.0)

Self-hosted Go 1.26 + Vue 3/TypeScript file manager hardened for **TrueNAS multi-user SMB deployments** over LAN and WireGuard (`Security > Speed > Usability/Simplicity`).

- **Base upstream tag:** `backup/upstream-v0.72.0` (`cf60a11`)
- **Pruned fork:** Unused upstream trees (`e2e/`, `desktop/`, `docs/`, `docs-site/`, `packaging/`, `demo/`, `deploy/casaos/`, `backend/examples/`, `backend/cmd/filex-watch/`) are excluded from this repository.
- **Core security invariants (ADR-001..008):**
  - Envelope-encrypted per-user SMB credential vault (`AES-256-GCM` per-record 32-byte DEK + `kid`-keyed KEK ring + AAD).
  - Volatile encrypted session-RAM fallback strictly for `local`/`ldap` logins (zeroized on logout, TTL expiry, and shutdown); OIDC/SSO strictly fails with `428 vault_required`.
  - Isolated SMB connection pool keyed by `(storage_id, user_id, effective_smb_username, credential_generation)`.
  - Partitioned RAM-only per-user directory & access cache (`DirCache`) keyed by `(storage_id, user_id, cred_gen, acl_version, cache_version, path)`—no manifest files ever written onto SMB datasets.
  - Hard-fail ZFS mount sentinel guards (`sentinel_path` / `require_sentinel`) before `local.Driver.Init`, sync, lazy reconcile, rescan, delete, and trash purge.
  - Caddy omitted by default in the TrueNAS compose stack (`docker-compose.truenas.yml`); TLS/HSTS/strict CSP are deferred to your external reverse proxy.

---

## Quick Start (TrueNAS + Custom App YAML)

### 1. Run the Install / Update Script

```bash
./deploy/compose/install-update-truenas.sh
```

By default, the script:
1. Checks `/mnt/Server/Apps/data/sure/filex.env` and preserves any existing values (prompting interactively only for missing values, with hidden input for `FILEX_SECRET_KEY`).
2. Compares local `HEAD` against `origin/main` and pulls fast-forward updates only when available.
3. Checks `docker image inspect filex-truenas:latest` and rebuilds from `docker/Dockerfile` only when the image is missing or new commits were pulled.
4. Writes the env file atomically with mode `0600` and LF line endings.

Non-interactive / CI flags:

```bash
NONINTERACTIVE=1 SKIP_BUILD=1 ENV_FILE=/mnt/Server/Apps/data/sure/filex.env \
  IMAGE_TAG=filex-truenas:latest BRANCH=main \
  ./deploy/compose/install-update-truenas.sh
```

### 2. TrueNAS Custom App YAML (Mount Parity & `env_file` Wiring)

For TrueNAS Custom App deployments matching `/mnt/Server/Apps/data/sure:/data` and `/mnt/Server/medien/people:/mnt/media`:

```yaml
services:
  filex:
    image: filex-truenas:latest
    container_name: filex
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:5212:5212"
    env_file:
      - /mnt/Server/Apps/data/sure/filex.env
    volumes:
      - /mnt/Server/Apps/data/sure:/data
      - /mnt/Server/medien/people:/mnt/media
    tmpfs:
      - /tmp:size=512m,mode=1777
```

> [!IMPORTANT]
> **Avoid `environment:` shadowing:** Do **not** declare `FILEX_SECRET_KEY: ${FILEX_SECRET_KEY:-}` or `FILEX_SECRET_KEYS: ${FILEX_SECRET_KEYS:-}` under `environment:` when using `env_file:`. Compose `environment:` overrides `env_file:`, so an empty `${...}` interpolation erases the secret from `filex.env` and triggers a startup failure when `FILEX_REQUIRE_SECRET_KEY=true`.

### 3. First Login & Admin Password Discovery / Reset

- If `FILEX_ADMIN_EMAIL` and `FILEX_ADMIN_PASSWORD` are **not** set on first boot (empty `users` table), `filex` generates a random password for `admin@local`, prints it once to container logs (`docker logs filex`), and writes it with mode `0600` to `/data/.first-run.txt` (host path `/mnt/Server/Apps/data/sure/.first-run.txt`).
- To reset or rotate an admin password later:
  ```bash
  docker exec -it filex /usr/local/bin/filex admin random-password --email admin@local
  # or set an explicit password:
  docker exec -it filex /usr/local/bin/filex admin reset-password --email admin@local
  ```

---

## Complete Environment Variable Map

All variables below are verified directly against `backend/internal/config/config.go`, `docker/entrypoint.sh`, and `docker/Dockerfile`.

### Build & Container Runtime Variables

| Variable | Scope | Purpose | When to set | Recommended / Safe Value | Origin |
|---|---|---|---|---|---|
| `NODE_OPTIONS` | Build (`Dockerfile`) | Node heap budget for `vue-tsc` + `vite build` | Local/CI frontend builds | `--max-old-space-size=4096` | Upstream |
| `PUID` | Container (`entrypoint.sh`) | Numeric UID owning `/data` before dropping root | Always on TrueNAS | `568` (or dataset owner UID) | Upstream |
| `PGID` | Container (`entrypoint.sh`) | Numeric GID owning `/data` before dropping root | Always on TrueNAS | `568` (or dataset owner GID) | Upstream |
| `FILEX_DATA_DIR` | Runtime + `entrypoint.sh` | Directory for SQLite DB, Bleve index, thumbs, staging, `.first-run.txt` | Only if overriding `/data` | `/data` (SSD/NVMe only) | Upstream |
| `FILEX_LISTEN` | Runtime (`config.go`) | HTTP listen address (`host:port` or `:port`) | Custom port/bind inside container | `:5212` (bind loopback in YAML) | Upstream |

### Security, Vault, Proxy & Auth Variables

| Variable | Scope | Purpose | When to set | Recommended / Safe Value | Origin |
|---|---|---|---|---|---|
| `FILEX_SECRET_KEY` | Secret (`config.go`, `sealstore`) | Master AES-256 key for `sealstore` (`storages.config_json`, TOTP, SMTP, OIDC, webhooks) and KEK fallback (`kid=default`) | Always in production | 32-byte `openssl rand -base64 32` | Upstream + ADR-001/002 |
| `FILEX_SECRET_KEYS` | Secret (`config.go`, `secretbox`) | Comma-separated `kid:key` KEK ring for `user_smb_credentials` envelope encryption | Always for per-user SMB / KEK rotation | `k1:<base64-32B-key>` | Fork (ADR-001) |
| `FILEX_SECRET_KEY_ACTIVE` | Runtime (`config.go`) | Active `kid` from `FILEX_SECRET_KEYS` used to wrap new/rotated DEKs | When `FILEX_SECRET_KEYS` has ≥1 key | `k1` (bump to `k2` on rotation) | Fork (ADR-001) |
| `FILEX_REQUIRE_SECRET_KEY` | Runtime (`config.go`, `server.go`) | Hard-fails startup if no valid KEK is loaded | Always in production | `true` | Fork (ADR-001) |
| `FILEX_SMB_PER_USER` | Runtime (`config.go`, `server.go`) | Enforces startup key check for per-user SMB mode | When using shared SMB datasets | `true` | Fork (ADR-002) |
| `FILEX_PUBLIC_URL` | Runtime (`config.go`, `auth.go`) | External browser origin; drives share links, OIDC callbacks, and `https://` `Secure` cookie check | Always | `http://127.0.0.1:5212` (deferred TLS) or `https://files.example` | Upstream |
| `FILEX_TRUSTED_PROXIES` | Runtime (`config.go`, `clientip`) | Comma-separated CIDRs or `auto`/`loopback`/`private`/`link-local`/`none` allowed to supply `X-Forwarded-For`/`X-Real-IP`/`X-Forwarded-Proto` | Always | `loopback` (or exact proxy CIDR) | Upstream |
| `FILEX_FRAME_ANCESTORS` | Runtime (`config.go`, `secheaders`) | Extra origins allowed in `CSP: frame-ancestors 'self' ...` | Only if embedding UI | Empty (`""`) | Upstream |
| `FILEX_CORS_ALLOWED_ORIGINS` | Runtime (`config.go`, `origin_guard`) | Trusted cross-origin callers for CORS + CSRF origin guard | Only for external frontends | Empty (`""`) | Upstream |
| `FILEX_COOKIE_DOMAIN` | Runtime (`config.go`, `auth.go`) | Cookie `Domain` attribute | Multi-subdomain SSO only | Empty (host-only cookie) | Upstream |
| `FILEX_AUTH_DRIVERS` | Runtime (`config.go`) | Enabled login drivers (`local`, `ldap`, `oidc`, `proxyheader`, `pam`, `windows`) | Restricting auth methods | `local` or `local,ldap` | Upstream |
| `FILEX_AUTH_RECOVERY_LOGIN` | Runtime (`config.go`) | Keeps local recovery login active when `local` is omitted | OIDC-only deployments | `true` | Upstream |
| `FILEX_ADMIN_EMAIL` | Boot seed (`config.go`) | First-boot admin email (ignored once users exist) | Optional first boot | Empty or `admin@local` | Upstream |
| `FILEX_ADMIN_PASSWORD` | Boot seed (`config.go`) | First-boot admin password (ignored once users exist) | Optional automated boot | Empty (use `.first-run.txt`) | Upstream |

### Protocol & Feature Kill Switches

| Variable | Scope | Purpose | Recommended TrueNAS Value | Origin |
|---|---|---|---|---|
| `FILEX_S3` | Runtime (`config.go`) | Enable/disable S3-compatible API (`/s3`, default ON upstream) | `0` | Upstream |
| `FILEX_DAV` | Runtime (`config.go`) | Enable/disable WebDAV endpoint (`/dav`, default ON upstream) | `0` | Upstream |
| `FILEX_SFTP` | Runtime (`config.go`) | Enable/disable SFTP server (default OFF) | `0` | Upstream |
| `FILEX_FTPS` | Runtime (`config.go`) | Enable/disable FTP/FTPS server (default OFF) | `0` | Upstream |
| `FILEX_NFS` | Runtime (`config.go`) | Enable/disable NFSv3 server (default OFF) | `0` | Upstream |
| `FILEX_PLUGINS_DISABLED` | Runtime (`config.go`) | Disable out-of-process storage plugin subprocesses | `1` | Upstream |
| `FILEX_APP_PLUGINS_DISABLED` | Runtime (`config.go`) | Disable in-process Wasm app plugins | `1` | Upstream |
| `FILEX_COEDIT` | Runtime (`config.go`) | Enable/disable collaborative editing relay (default ON upstream) | `0` | Upstream |
| `FILEX_ONLYOFFICE_URL` | Runtime (`config.go`) | ONLYOFFICE Document Server URL | `""` (disabled) | Upstream |
| `FILEX_DRAWIO_URL` | Runtime (`config.go`) | Draw.io editor URL | `""` (disabled) | Upstream |
| `FILEX_SEARCH_ENABLED` | Runtime (`config.go`) | Enable/disable Bleve search index | `true` | Upstream |
| `FILEX_SEARCH_MEMORY_PERCENT` | Runtime (`config.go`) | Bleve indexing memory budget % | Default | Upstream |
| `FILEX_THUMBS_ENABLED` | Runtime (`config.go`) | Enable/disable thumbnail generation (bounded to 4 background workers) | `true` | Upstream + ADR-004 |
| `FILEX_DB_DRIVER` / `FILEX_DB_DSN` | Runtime (`config.go`) | Database backend (`sqlite`, `postgres`, `mysql`) | `sqlite` (default in `/data`) | Upstream |
| `FILEX_LOG_LEVEL` / `FILEX_LOG_FORMAT` | Runtime (`config.go`) | Stderr log verbosity (`info`/`debug`/`warn`/`error`) and format (`text`/`json`), wrapped by `WrapRedact` | `info` / `json` | Upstream + ADR-001 |

---

## Settings Walkthrough

- **Auth & Vault (`PUT/GET/DELETE /api/auth/smb-credentials`):**
  - Users store their SMB credentials via `/api/auth/smb-credentials` (`Cache-Control: no-store`). Passwords are encrypted with a fresh 32-byte DEK (`AES-256-GCM` + `AAD = "user_smb_credentials:<user_id>"`) wrapped by the active KEK from `FILEX_SECRET_KEYS`.
  - For `local` and `ldap` logins without a vault row, `SessionCache` holds the login password in volatile RAM encrypted under an ephemeral startup key, zeroized on logout, TTL expiry, or shutdown.
  - OIDC/SSO sessions never populate `SessionCache`; without a vault row, SMB access fails closed with `HTTP 428 vault_required`.
- **KEK Rotation:** Add `k2:<new_key>` to `FILEX_SECRET_KEYS`, set `FILEX_SECRET_KEY_ACTIVE=k2`, and restart. Existing `k1` rows remain decryptable until re-wrapped (`RotateEnvelope` / user update).
- **Cache Invalidation (`acl_version` + `credential_generation`):** Every vault `PUT`/`DELETE`, file grant mutation (`grants.go`), or `perm.InvalidateFor(...)` call bumps `ACLVersion()` / `DirCache.Bump()` and evicts the user's pooled SMB sessions (`Pool.EvictUser`).
- **ZFS Sentinel Guards:** Set `sentinel_path: ".filex-mount-sentinel"` and `require_sentinel: true` on `local` or `smb` storages. `local.Driver.Init` refuses `os.MkdirAll`, and sync/lazy/rescan/delete/trash purge abort with `ErrSentinelMissing` (`503 sentinel_missing`) if the sentinel is absent.
- **WireGuard & Proxy Deferral:** While Caddy/TLS is deferred, bind `127.0.0.1:5212` (or your WireGuard interface IP) with `FILEX_TRUSTED_PROXIES=loopback`. When adding an external TLS reverse proxy later, set `FILEX_PUBLIC_URL=https://...`, add the proxy's exact CIDR to `FILEX_TRUSTED_PROXIES`, and roll out HSTS + CSP in stages.

---

## Storage Configuration Guide

Retained storage drivers in `backend/internal/storage/drivers/`:

1. **`smb` (Recommended for TrueNAS shared `media/person*` datasets)**
   - Key fields: `host`, `port` (default `445`), `share` (e.g., `media`), `per_user_auth: true`, `root` (optional when `per_user_auth: true` so share root is allowed), `sentinel_path`, `require_sentinel`.
   - When `per_user_auth: true`, static `user`/`password` are ignored and never used as fallback.
2. **`local` (Host bind-mount, e.g., `/mnt/media`)**
   - Key fields: `path` (non-root), `follow_symlinks` (keep `false`), `sentinel_path`, `require_sentinel: true`.
   - With `require_sentinel: true`, `Init` fails closed if the mountpoint or sentinel file is missing rather than creating an empty directory over an unmounted ZFS dataset.
3. **`sftp`** — `host`, `port`, `user`, `password` / `private_key` / `key_path`, `root`, `known_hosts` / `host_key` (`insecure_skip_host_key` must remain `false`).
4. **`webdav`** — `url`, `user`, `password`, `root`.
5. **`s3`** — `bucket`, `prefix`, `region`, `endpoint`, `access_key`, `secret_key`, `path_style`, `disable_presign`.
6. **`ftp`** — `host`, `port`, `user`, `password`, `root`, `tls` (explicit FTPS recommended), `passive`.

All secret fields inside `storages.config_json` are sealed at rest by `sealstore` when `FILEX_SECRET_KEY` is configured.

---

## Deep Reference

See [deploy/ARCHITECTURE-TRUENAS.md](deploy/ARCHITECTURE-TRUENAS.md) for end-to-end request/auth/SMB/upload/download flows, ADR-001..008 data-flow diagrams, and operational runbooks, and [deploy/README.md](deploy/README.md) for Compose stack details.
