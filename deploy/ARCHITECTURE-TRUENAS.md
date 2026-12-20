# TrueNAS Multi-User SMB Architecture & Operations Reference

This document details the security boundaries, ADR-001..008 data flows, and operational runbooks for the pruned `filex` v0.72.0 TrueNAS fork (`origin/main`, upstream baseline tag `backup/upstream-v0.72.0`).

---

## 1. End-to-End Request, Auth, SMB & Trust-Boundary Flows

```
WireGuard / LAN Client
  │  (HTTPS via external reverse proxy, or private HTTP on loopback/WG while TLS is deferred)
  ▼
External Reverse Proxy (optional, e.g. Nginx / Traefik / HAProxy)
  │  Forwards X-Forwarded-For, X-Real-IP, X-Forwarded-Proto
  ▼
filex HTTP Router (backend/internal/api/routes.go)
  ├── clientip.FromRequest: trusts X-Forwarded-* ONLY if peer ∈ FILEX_TRUSTED_PROXIES
  ├── originGuard: enforces Sec-Fetch-Site / Origin against PublicURL + CORS allowlist
  ├── secheaders.Middleware: strips Server & X-Powered-By; sets X-Content-Type-Options: nosniff,
  │                          Referrer-Policy, and HTML CSP (frame-ancestors 'self'; frame-src 'self')
  ├── APINoStore: defaults /api/* to Cache-Control: no-store
  └── Auth Middleware: resolves session cookie (HttpOnly, SameSite=Lax, Secure if HTTPS/trusted proxy)
                       or API token -> attaches User + SessionToken to ctx
        │
        ├──► SMB Vault (/api/auth/smb-credentials: GET/PUT/DELETE, Cache-Control: no-store)
        │      └── KeyRing.SealEnvelope(pw, AAD="user_smb_credentials:<uid>") -> SQLite
        │
        └──► File Manager / Thumb / Search / Upload / Download
               ├── Per-user SMB Storage (`per_user_auth: true`):
               │     1. DirCache lookup (RAM only, TTL 15s) keyed by:
               │        (storage_id, user_id, cred_gen, acl_version, cache_version, path)
               │     2. On miss -> smbvault.Resolver:
               │          Tier 1: user_smb_credentials (DEK unwrapped via kid in KeyRing)
               │          Tier 2: SessionCache (RAM AES-256-GCM, local/ldap ONLY)
               │          Tier 3: OIDC/SSO or missing -> HTTP 428 vault_required (hard fail)
               │     3. smb.Pool.Current keyed by:
               │        (storage_id, user_id, effective_smb_username, credential_generation)
               │     4. Native SMB ACL enforced by TrueNAS Samba on the user's TCP session
               │
               └── Local / Sentinel-Guarded Storage (`require_sentinel: true`):
                     CheckSentinel(ctx, drv, cfg) -> aborts with 503 sentinel_missing
                     before Init MkdirAll, poll sync, lazy reconcile, rescan, delete, or trash purge
```

### Trust Boundaries & Proxy Rules (`clientip` + `auth.go`)
- **`FILEX_TRUSTED_PROXIES`:** `clientip.FromRequest` inspects the socket peer IP first. `X-Forwarded-For` and `X-Real-IP` are ignored unless the peer matches `FILEX_TRUSTED_PROXIES` (default `auto` in `config.go`; `loopback` in `docker-compose.truenas.yml`), and chains are walked right-to-left so client-spoofed leftmost entries are ignored.
- **Session Cookies:** Issued `HttpOnly: true`, `SameSite: Lax`. `Secure` is set when `r.TLS != nil`, `FILEX_PUBLIC_URL` starts with `https://`, or `clientip.PeerTrusted(r) && X-Forwarded-Proto == https`. Untrusted peers cannot spoof `X-Forwarded-Proto` to manipulate cookie flags.

---

## 2. ADR-001..008 Data Flows

1. **ADR-001 — Envelope Encryption (`backend/internal/secretbox/envelope.go`, `sealstore`)**
   - `KeyRing` parses `FILEX_SECRET_KEYS` (`kid1:key1,kid2:key2`), `FILEX_SECRET_KEY_ACTIVE`, and `FILEX_SECRET_KEY` (`kid="default"`).
   - `SealEnvelope` generates a fresh 32-byte random DEK per record, encrypts the SMB password with AES-256-GCM bound to `AAD = "user_smb_credentials:<user_id>"`, wraps the DEK with the active KEK bound to the same AAD, and zeroizes (`clear(dek)`) before returning.
   - `sealstore` wraps `db.Store` to seal/open `storages.config_json` secret fields (`AAD = "storages.config_json:<driver>:<key>"`), TOTP secrets, SMTP passwords, webhook secrets, and tenant OIDC secrets. `SealAtRest` upgrades legacy plaintext rows on startup.
   - Startup refuses to boot if `!keyRing.Enabled()` and `FILEX_REQUIRE_SECRET_KEY=true`, `FILEX_SMB_PER_USER=true`, any `user_smb_credentials` row exists, or any enabled storage uses `per_user_auth`.

2. **ADR-002 — Zero-Prompt SMB Resolver, `SessionCache` & Isolated Pool (`smbvault/`, `storage/drivers/smb/pool.go`)**
   - `Auth.Login` stores encrypted login credentials in `SessionCache` (ephemeral 32-byte startup key) strictly for `local` and `ldap`. `OIDCCallback` records `"oidc"` with `nil` password.
   - `Auth.Logout`, TTL expiry, `DeleteUser`, and server shutdown call `zeroize()` (`clear(nonce)`, `clear(ciphertext)`).
   - `smb.Pool` isolates TCP/SMB sessions by `PoolKey{StorageID, UserID, EffectiveSMBUsername, CredentialGeneration}` (5m idle TTL, max 128 sessions). SMB `STATUS_ACCESS_DENIED` (`0xC0000022`) maps to `storage.ErrPermission` (`403 permission_denied`), distinct from `ErrReadOnly`.

3. **ADR-003 — Partitioned Cache, ACL Isolation & Log Redaction (`dir_cache.go`, `thumb.go`, `search.go`, `redact.go`)**
   - Per-user SMB listings (`vfIndex`) bypass the shared `nodes` DB table and use `DirCache` (RAM only; never writes manifest files onto SMB shares).
   - `acl.Resolver.ACLVersion()` sums `aclVersion + perm.Generation()`, so any file grant change (`grants.go`), role/group edit (`perm.InvalidateFor`), or SMB vault change (`smb_credentials.go`) immediately invalidates `DirCache`.
   - `streamBody` and `Thumb.authorize` run `checkSMBAccess` before reading `filecache` or thumbnail JPEGs, block signed-URL bypass on per-user SMB, and return `Cache-Control: no-store`.
   - `Search` filters per-user SMB hits through `checkSMBAccess` and drops unauthorized/errored hits without leaking existence or snippets.
   - `observability.WrapRedact` wraps stderr `slog` handlers unconditionally, scrubbing `Authorization`/`Cookie`/`Set-Cookie`/`X-API-Key` headers, `NTLM`/`Bearer` tokens, URL/UNC `user:pass@` creds, and secret KV pairs.

4. **ADR-004 — ZFS Sentinel Guards & Navigation/WireGuard Speed**
   - `storage.CheckSentinel` verifies `sentinel_path` via `drv.Stat`. `local.Driver.Init` skips `os.MkdirAll` and fails closed when `require_sentinel` or `sentinel_path` is set and the mount/sentinel is missing.
   - Sync poll (`poll.go`), lazy reconcile (`lazy.go`), folder rescan (`rescan.go`), delete (`vfDelete`), and trash purge (`purgeOne`) all abort on `ErrSentinelMissing` before creating tombstones.
   - Directory listings support `?limit=&cursor=` keyset pagination (`pagination.go`); `dispatchThumb` is bounded by a 4-worker semaphore (`thumbDispatchSem`); `hydrateThumbs` caps eager generation at 60 items per listing; `smb.Driver` caches `knownDirs` per session (30s TTL) to cut `mkdirAll` stat amplification.
   - `packages/core/src/lib/uploadBatcher.ts` + `useUploadChunked.ts` + `FileExplorer.vue` provide 8-attempt exponential jittered backoff (500ms–30s), small-file micro-batching (≤25 files / ≤8 MiB), and bounded concurrency (`3`).

5. **ADR-005..008 — Surface Pruning, Upload/Archive Guards & Caddy-Free TrueNAS**
   - `vfUpload` caps multipart bodies at `256 MiB` (`413 upload_too_large`); `archive.go` enforces fallback entry/byte caps and streaming `limitedCountingReader` against spoofed `UncompressedSize64` zip bombs.
   - `secheaders` strips `Server` and `X-Powered-By` on all responses.
   - `deploy/compose/docker-compose.truenas.yml` omits Caddy, binds loopback/private with `filex-internal` bridge network, and disables `S3`, `DAV`, `SFTP`, `FTPS`, `NFS`, `PLUGINS`, `APP_PLUGINS`, and `COEDIT`.

---

## 3. Operational Runbooks

### A. First Login & Admin Bootstrap
1. Start the container and inspect `/mnt/Server/Apps/data/sure/.first-run.txt` (or `docker logs filex`) for the generated `admin@local` password.
2. Sign in at `/admin`, immediately change the password, and remove `.first-run.txt` if desired.
3. To reset or randomize later:
   ```bash
   docker exec -it filex /usr/local/bin/filex admin random-password --email admin@local
   ```

### B. KEK Rotation (`FILEX_SECRET_KEYS` / `FILEX_SECRET_KEY_ACTIVE`)
1. Generate a new 32-byte key: `openssl rand -base64 32`.
2. Update `/mnt/Server/Apps/data/sure/filex.env`:
   ```env
   FILEX_SECRET_KEYS=k1:<old_key>,k2:<new_key>
   FILEX_SECRET_KEY_ACTIVE=k2
   ```
3. Restart `filex`. Keep `k1` in `FILEX_SECRET_KEYS` until all existing `user_smb_credentials` rows have been rotated or re-saved.

### C. Forcing SMB Session & Cache Eviction (`credential_generation` Bump)
- When a user updates or deletes their SMB password via `PUT`/`DELETE /api/auth/smb-credentials`, `UpsertUserSMBCredential` increments `credential_generation`, `Pool.EvictUser(userID)` closes active SMB sockets, and `ACL.BumpACLVersion()` + `DirCache.InvalidateUser(userID)` invalidate cached listings and access verdicts immediately.

### D. ZFS Encrypted Dataset Lock / Unmount Recovery
1. Symptom: `503 sentinel_missing` on UI operations and `"sentinel guard aborted ..."` in stderr logs. Catalogue rows and trash remain intact (zero tombstones generated).
2. Unlock and mount the encrypted ZFS dataset on TrueNAS (`zfs load-key` + `zfs mount`).
3. Verify the sentinel file (e.g. `.filex-mount-sentinel`) is readable inside the dataset root.
4. Restart `filex` (if `local.Driver.Init` failed at boot) or trigger a normal folder browse/sync.

### E. Rollback to Upstream `v0.72.0`
- Annotated baseline tag `backup/upstream-v0.72.0` points to upstream commit `cf60a11`.
- Archived upstream trees are stored outside the build context in `/home/antigravity/upstream-excluded-v0.72.0.tar.xz` and `/home/antigravity/upstream-excluded-casaos-v0.72.0.tar.xz`.
- To inspect or restore upstream state in a separate branch:
  ```bash
  git checkout -b rollback/upstream backup/upstream-v0.72.0
  ```

### F. Pre-Existing `plugin-memfs` Test Exclusions
- Because `backend/examples/` was pruned per the compression manifest, 3 pre-existing Go tests that invoke `go build` on `examples/plugin-memfs` are expected to fail if run:
  - `backend/internal/api/handlers/app_store_storage_test.go:80`
  - `backend/internal/plugin/manager_test.go:327`
  - `backend/internal/plugin/sockdir_test.go:92`
