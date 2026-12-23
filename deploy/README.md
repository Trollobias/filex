# `deploy/` — Deployment Manifests & Guides

All deployment manifests in this pruned `filex` v0.72.0 repository live under `deploy/compose/`.

## Available Compose Stacks & Helpers

| File | Purpose |
|---|---|
| [`compose/docker-compose.truenas.yml`](compose/docker-compose.truenas.yml) | **Hardened single-container stack:** loopback/private-bound (`127.0.0.1:5212`), `filex-internal` bridge network, SSD `/data`, unused protocols (`S3`, `DAV`, `SFTP`, `FTPS`, `NFS`, plugins, `coedit`) disabled, no bundled proxy. |
| [`compose/.env.truenas.example`](compose/.env.truenas.example) | Environment template for `FILEX_SECRET_KEYS`, `PUID`/`PGID`, `FILEX_PUBLIC_URL`, `FILEX_TRUSTED_PROXIES`, and staged TLS/HSTS/CSP notes. |
| [`compose/install-update-truenas.sh`](compose/install-update-truenas.sh) | Idempotent install/update helper: checks existing `filex.env`, `git` remote updates, and Docker image state; writes `0600` LF env file; gates rebuilds. |
| [`compose/docker-compose.minimal.yml`](compose/docker-compose.minimal.yml) | Minimal single-container SQLite + local `/srv/files` stack. |
| [`compose/docker-compose.full.yml`](compose/docker-compose.full.yml) | Full stack with PostgreSQL, Redis, bundled Caddy (`compose/Caddyfile`), and opt-in profiles (`drawio`, `versitygw`, `clamav`, `onlyoffice`). |
| [`compose/docker-compose.multi-tenant.yml`](compose/docker-compose.multi-tenant.yml) | Multi-tenant stack with inline Caddy for on-demand TLS. |

## Documentation & Guides

- **[Software & Architecture Reference](REFERENCE.md)**
- **[01 — Quick Start, Install Script & Environment Variables](guides/01-quickstart-and-install.md)**
- **[02 — Standalone Docker & Compose Deployments](guides/02-standalone-and-compose.md)**
- **[03 — NAS Mounts, Per-User SMB, ACLs & Sentinel Guards](guides/03-nas-and-smb.md)**
- **[04 — WireGuard VPN, Reverse Proxies, Cookies & TLS/HSTS/CSP](guides/04-reverse-proxy-and-vpn.md)**
- **[05 — Operations, Key Rotation, Backups & Troubleshooting](guides/05-operations-and-troubleshooting.md)**
- **[Immich External Library Bridge (ADRs, Glossary & Config)](IMMICH-BRIDGE.md)**

## TrueNAS Custom App End-to-End Runbook

1. **Build & generate `0600` secrets:** Run `./deploy/compose/install-update-truenas.sh` to check `origin/main`, prompt/generate `FILEX_SECRET_KEY` + `FILEX_SECRET_KEYS`, write `/mnt/Server/Apps/data/sure/filex.env` (`0600`, LF-only), and build `filex-truenas:latest`.
2. **Deploy Custom App YAML:** Mount `/mnt/Server/Apps/data/sure:/data` (SSD/NVMe) and `/mnt/Server/medien/people:/mnt/media` (avoid `/mnt/Server/medien:/mnt/media/people` if `people` subdirs are expected directly under `/mnt/media`; note `FILEX_SMB_ROOT_MOUNT` is not read by `config.go`). Load secrets via `env_file:` without `FILEX_SECRET_*: ${FILEX_SECRET_*: -}` shadowing in `environment:`, set `PUID=568` / `PGID=568`, bind `127.0.0.1:5212:5212` (Caddy omitted by default; TLS/HSTS/CSP deferred to external proxy), and set `FILEX_TRUSTED_PROXIES=loopback` (or your WireGuard/proxy CIDR).
3. **Bootstrap & configure:** Read `/mnt/Server/Apps/data/sure/.first-run.txt` (or `docker logs filex`) for `admin@local` first-login password, configure `smb` (`per_user_auth: true`, `sentinel_path: .filex-mount-sentinel`, `require_sentinel: true`), enable `rbac_enabled`, and assign whole-storage access in **Storages → Access** or per-folder access in **Explorer → Permissions**.
4. **Verify & rollback:**
   ```bash
   bash -n deploy/compose/install-update-truenas.sh
   docker compose -f deploy/compose/docker-compose.truenas.yml --env-file deploy/compose/.env.truenas.example config >/dev/null
   # Rollback to upstream baseline tag if needed:
   git checkout -b rollback/upstream backup/upstream-v0.72.0
   ```
   Common failure modes: `428 vault_required` (OIDC user missing `/api/auth/smb-credentials` entry), `503 sentinel_missing` (locked/unmounted ZFS dataset), and startup abort on missing `FILEX_SECRET_KEY`/`FILEX_SECRET_KEYS` (empty `environment:` shadowing `env_file:`).
