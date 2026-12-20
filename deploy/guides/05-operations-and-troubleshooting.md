# 05 — Operations, Key Rotation, Backups & Troubleshooting

## First Login & Admin Bootstrap

- If `FILEX_ADMIN_EMAIL` and `FILEX_ADMIN_PASSWORD` are unset on first boot (empty `users` table), `filex` creates `admin@local` with a random password, prints it once to container logs (`docker logs filex`), and writes it with mode `0600` to `/data/.first-run.txt`.
- Sign in, change the password immediately, and optionally delete `.first-run.txt`.
- To reset or randomize an admin password later:
  ```bash
  docker exec -it filex /usr/local/bin/filex admin random-password --email admin@local
  # or interactive prompt:
  docker exec -it filex /usr/local/bin/filex admin reset-password --email admin@local
  ```

---

## KEK Rotation (`FILEX_SECRET_KEYS`)

1. Generate a new 32-byte key:
   ```bash
   openssl rand -base64 32
   ```
2. Add the new key to `FILEX_SECRET_KEYS` and switch `FILEX_SECRET_KEY_ACTIVE` in `filex.env`:
   ```env
   FILEX_SECRET_KEYS=k1:<old_key>,k2:<new_key>
   FILEX_SECRET_KEY_ACTIVE=k2
   ```
3. Restart `filex`. Keep `k1` in `FILEX_SECRET_KEYS` until all existing `user_smb_credentials` rows have been re-saved or rotated.

---

## Permissions: `filex` RBAC vs. Filesystem UIDs

- **`PUID` / `PGID`:** Controls the OS user inside the container that owns `/data` (SQLite, Bleve, thumbnails, staging) and any `local` bind-mounted paths. Set these to match your NAS dataset owner (commonly `568:568` on TrueNAS).
- **Per-User SMB:** OS/ZFS permissions on shared datasets are enforced by the Samba server using the authenticated user's SMB credentials—not by the container's `PUID`/`PGID`.
- **`filex` Roles & Grants:** Application-level sharing, quotas, and admin capabilities are governed by `filex` roles and file grants. Mutating grants or roles automatically bumps `acl_version` and clears `DirCache`.

---

## ZFS Lock / Unmount Recovery (`503 sentinel_missing`)

1. **Symptom:** UI requests return `503 sentinel_missing` and stderr logs show sentinel guard aborts. Indexed catalogue rows and trash remain intact (no tombstones are created).
2. **Recovery:**
   - Unlock and mount the encrypted ZFS dataset (`zfs load-key` + `zfs mount`).
   - Confirm the sentinel file (e.g., `.filex-mount-sentinel`) is readable at the dataset root.
   - Restart `filex` if `local.Driver.Init` failed during container startup, or browse the folder to resume normal sync.

---

## Backups & Rollback

- **What to back up:** Back up `/data` (specifically `filex.db` and `filex.env` with mode `0600`). Bleve search indexes and thumbnails under `/data` can be regenerated if needed.
- **Upstream baseline:** Annotated git tag `backup/upstream-v0.72.0` (`cf60a11`) marks the upstream baseline before pruning and hardening. To inspect upstream in a separate branch:
  ```bash
  git checkout -b rollback/upstream backup/upstream-v0.72.0
  ```
- **Test note:** Because `backend/examples/` was pruned from this repository, 3 pre-existing Go tests that build `examples/plugin-memfs` (`app_store_storage_test.go`, `manager_test.go`, `sockdir_test.go`) are expected to fail if invoked directly.
