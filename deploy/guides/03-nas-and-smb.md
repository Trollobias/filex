# 03 — NAS Mounts, Per-User SMB, ACLs & Sentinel Guards

## Supported Storage Drivers

`filex` retains 6 storage drivers under `backend/internal/storage/drivers/`:
- **`smb`** (`poll`, default `port: 445`) — Recommended for multi-user TrueNAS datasets (e.g., `media/personA`, `media/personB`); `per_user_auth: true` unlocks shared root.
- **`local`** (`lazy`, `watch=true`) — Host bind mounts (e.g., `/mnt/media`) with optional sentinel guards and `lazy_fields` (`lazy_fill`: `background` | `on_open`, `lazy_max_watches`: `1024`, `lazy_watch_ttl`: `60`).
- **`s3`** (`poll`, `presign=true`, `disable_presign=true` supported), **`webdav`** (`poll`, `attempt_timeout_s` default `30`), **`sftp`** (`poll`, `insecure_skip_host_key` defaults to `false`), **`ftp`** (`poll`).

Common `scan_fields` across drivers: `scan_exclude` and `catalogue_repair` (`automatic` | `warn`). Sentinel guard fields on `local` and `smb`: `sentinel_path` and `require_sentinel`.

Secret fields sealed at rest by `sealstore` (when `FILEX_SECRET_KEY` is configured) and never logged (`WrapRedact`):
- `ftp`, `smb`, `webdav`: `password`
- `s3`: `access_key`, `secret_key`
- `sftp`: `password`, `private_key`

---

## Configuring Per-User SMB (`per_user_auth: true`)

1. Ensure `FILEX_REQUIRE_SECRET_KEY=true`, `FILEX_SMB_PER_USER=true`, `FILEX_SECRET_KEYS`, and `FILEX_SECRET_KEY` are set.
2. In the Admin UI, add an `smb` storage:
   - `host`: TrueNAS SMB IP or internal hostname (e.g., `10.8.0.1` or `127.0.0.1`)
   - `port`: `445`
   - `share`: SMB share name (e.g., `media`)
   - `per_user_auth`: `true`
   - `root`: optional (can be left empty when `per_user_auth: true` to mount the share root)
   - `sentinel_path`: `.filex-mount-sentinel`
   - `require_sentinel`: `true`
3. When `per_user_auth: true`, static `user` and `password` fields on the storage are ignored and never used as a fallback.

### How Users Supply SMB Credentials

- **Vault (`GET` / `PUT` / `DELETE /api/auth/smb-credentials`):** Users can save their SMB username/password in their account settings. Passwords are encrypted with a per-record 32-byte DEK (`AES-256-GCM` + `AAD = "user_smb_credentials:<user_id>"`) wrapped by the active KEK.
- **Session-RAM fallback (`local` / `ldap` only):** If a `local` or `ldap` user has no vault entry, `filex` encrypts their login password in volatile RAM (`SessionCache`) and uses it transparently for SMB connections. It is zeroized on logout, TTL expiry, or restart.
- **OIDC/SSO logins:** OIDC sessions never cache passwords in RAM. If an OIDC user has no vault entry, SMB access returns `HTTP 428 vault_required`.

### ACL Isolation & Cache Invalidation

- TrueNAS Samba enforces native SMB/ZFS ACLs on each user's isolated TCP connection—pooled by `(storage_id, user_id, effective_smb_username, credential_generation)`.
- Directory listings are cached in RAM (`DirCache`, 15s TTL) keyed by `(storage_id, user_id, cred_gen, acl_version, cache_version, path)`.
- Updating SMB credentials, changing file grants, or modifying user/group permissions immediately increments `credential_generation` or `acl_version`, evicts the user's pooled SMB sockets, and invalidates cached listings, search hits, and thumbnail/download access checks.

### Granting Whole-Storage vs. Per-Folder Access

- **Whole-storage access (`Storages → <storage> → Access`):**
  1. Ensure **Per-item access control (`rbac_enabled`)** is enabled (either save it in the storage form or click **Enable per-item access control** in the Access section).
  2. Focus or type in **Add a person or group…**, select the desired level (`Viewer` / `Editor` / `Owner`), and click a user/group from the dropdown (or press `Enter` on a unique/exact match) to assign immediately (`POST /api/files/permissions` on `<storage>://`).
- **Per-folder / per-file access (`Explorer → Permissions`):** Open a folder or file in the web explorer and use its **Permissions** panel to grant user/group access to that specific path.
- **Audit & revoke (`Dashboard → People & access → Folder access`):** Lists all existing whole-storage and per-folder grants for auditing and revocation (`GET`/`DELETE /api/admin/grants`); new grants are created from **Storages → Access** or **Explorer → Permissions**, not from this audit table.

---

## ZFS & Mount Sentinel Guards

To prevent `filex` from creating empty directories or tombstoning indexed files when an encrypted ZFS dataset is locked or unmounted:
1. Create a zero-byte sentinel file at the root of the unlocked dataset (e.g., `/mnt/Server/medien/people/.filex-mount-sentinel`).
2. Set `sentinel_path: ".filex-mount-sentinel"` and `require_sentinel: true` on the `local` or `smb` storage.
3. If the sentinel is missing, `local.Driver.Init` refuses `os.MkdirAll`, and sync, lazy reconcile, rescan, delete, and trash purge operations abort with `HTTP 503 sentinel_missing`.
