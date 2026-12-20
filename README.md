# filex (v0.72.0 — Multi-User NAS & SMB Edition)

**filex** is a self-hosted file manager built in Go 1.26 and Vue 3/TypeScript, hardened for multi-user NAS deployments (such as TrueNAS with shared SMB datasets) over LAN and WireGuard.

## Core Capabilities

- **Per-user SMB credential vault & isolation:** Stores per-user SMB passwords in an envelope-encrypted vault (fresh 32-byte `AES-256-GCM` DEK per record wrapped by a `kid`-tagged KEK ring). `local` and `ldap` logins can use a volatile encrypted session-RAM fallback (zeroized on logout, TTL expiry, and shutdown); OIDC/SSO sessions require an explicit vault entry (`HTTP 428 vault_required`) with no service-account fallback.
- **Isolated SMB connection pooling & native ACLs:** Pools SMB sessions by `(storage_id, user_id, effective_smb_username, credential_generation)`, delegating folder and file ACL enforcement directly to the SMB/ZFS server.
- **Partitioned RAM-only cache (zero share pollution):** Per-user directory listings and access verdicts are cached in RAM (`DirCache`) keyed by `(storage_id, user_id, cred_gen, acl_version, cache_version, path)` and invalidated immediately on credential or permission changes. No manifest or metadata files are written onto user or shared SMB datasets.
- **Mount & ZFS sentinel guards:** Optional `sentinel_path` and `require_sentinel` checks abort `local.Driver.Init`, polling sync, lazy reconcile, rescan, delete, and trash purge (`HTTP 503 sentinel_missing`) if an encrypted ZFS dataset or mountpoint is locked or unmounted, preventing mass tombstones.
- **WireGuard-resilient uploads & fast browsing:** Keyset/cursor pagination on directory listings, lazy viewport thumbnails with a bounded 4-worker dispatch semaphore, small-file micro-batching (up to 25 files / 8 MiB per batch), bounded upload concurrency, and 8-attempt exponential jittered backoff on chunked uploads.
- **Hardened HTTP surface:** Automatic stderr log redaction (`WrapRedact`), `no-store` defaults on `/api/*`, `Server`/`X-Powered-By` stripping, `Origin`/`Sec-Fetch-Site` CSRF protection, CIDR-validated `FILEX_TRUSTED_PROXIES`, and `256 MiB` multipart / streaming archive bomb guards.

## Documentation & Setup Guides

- **[Full Software & Architecture Reference](deploy/REFERENCE.md)** — Deep technical walkthrough of the Go backend, Vue frontend, storage drivers, auth/vaulting, caching, logging redaction, upload/download pipelines, and request lifecycle.
- **Setup & Operations Guides (`deploy/guides/`):**
  1. [Quick Start, Install Script & Environment Variables](deploy/guides/01-quickstart-and-install.md)
  2. [Standalone Docker & Compose Deployments](deploy/guides/02-standalone-and-compose.md)
  3. [NAS Mounts, Per-User SMB, ACLs & Sentinel Guards](deploy/guides/03-nas-and-smb.md)
  4. [WireGuard VPN, Reverse Proxies, Cookies & TLS/HSTS/CSP](deploy/guides/04-reverse-proxy-and-vpn.md)
  5. [Operations, Key Rotation, Backups & Troubleshooting](deploy/guides/05-operations-and-troubleshooting.md)
- **[Deployment Directory Overview](deploy/README.md)** — Compose stack inventory and helper script summary.

## Quick Start

Run the idempotent install/update helper on your Docker/TrueNAS host:

```bash
./deploy/compose/install-update-truenas.sh
```

Or deploy directly with Compose:

```bash
cp deploy/compose/.env.truenas.example deploy/compose/.env.truenas
docker compose -f deploy/compose/docker-compose.truenas.yml --env-file deploy/compose/.env.truenas up -d
```

See [01-quickstart-and-install.md](deploy/guides/01-quickstart-and-install.md) for all environment variables, non-interactive flags, and first-login admin password discovery.
