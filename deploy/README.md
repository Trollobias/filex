# `deploy/` — TrueNAS & Compose Deployment Reference

All deployment manifests in this pruned `filex` v0.72.0 fork live under `deploy/compose/` (app-store templates `helm/`, `runtipi/`, `unraid/`, `portainer/`, `glama/`, and `casaos/` were archived outside the repository).

## Available Compose Stacks

| File | Purpose |
|---|---|
| [`compose/docker-compose.truenas.yml`](compose/docker-compose.truenas.yml) | **Recommended TrueNAS stack:** Caddy-free, loopback/private-bound (`127.0.0.1:5212`), internal `filex-internal` bridge network, SSD `/data`, all unused protocols (`S3`, `DAV`, `SFTP`, `FTPS`, `NFS`, plugins, `coedit`) disabled. |
| [`compose/.env.truenas.example`](compose/.env.truenas.example) | Template for TrueNAS environment variables, KEK ring (`FILEX_SECRET_KEYS`), `PUID`/`PGID`, and deferred TLS/HSTS/CSP rollout notes. |
| [`compose/install-update-truenas.sh`](compose/install-update-truenas.sh) | Idempotent install/update helper: checks existing `filex.env`, `git` remote updates, and Docker image state; writes `0600` LF env file; gates rebuilds. |
| [`compose/docker-compose.minimal.yml`](compose/docker-compose.minimal.yml) | Minimal single-container SQLite + local `/srv/files` stack. |
| [`compose/docker-compose.full.yml`](compose/docker-compose.full.yml) | Full stack with PostgreSQL, Redis, bundled Caddy (`compose/Caddyfile`), and opt-in profiles (`drawio`, `versitygw`, `clamav`, `onlyoffice`). |
| [`compose/docker-compose.multi-tenant.yml`](compose/docker-compose.multi-tenant.yml) | Multi-tenant stack with inline Caddy for on-demand TLS. |

## TrueNAS Custom App YAML & `env_file` Wiring

When deploying via TrueNAS Custom App YAML with `/mnt/Server/Apps/data/sure:/data` and `/mnt/Server/medien/people:/mnt/media`:

1. Generate/update `/mnt/Server/Apps/data/sure/filex.env` with `./deploy/compose/install-update-truenas.sh` (mode `0600`).
2. Reference it via `env_file:` in your Custom App YAML.
3. **Do NOT** re-declare `FILEX_SECRET_KEY: ${FILEX_SECRET_KEY:-}` or `FILEX_SECRET_KEYS: ${FILEX_SECRET_KEYS:-}` inside `environment:`, because Compose `environment:` shadows `env_file:` with empty strings.

## Common Operational Notes

- **First-run admin credentials:** On an empty DB without `FILEX_ADMIN_EMAIL`/`FILEX_ADMIN_PASSWORD`, `filex` writes a one-time random password for `admin@local` to `/data/.first-run.txt` (`0600`) and prints it to stdout. Reset anytime with `filex admin random-password --email admin@local`.
- **SSD-only `/data`:** Keep `/data` (SQLite DB, Bleve index, thumbnails, staged uploads, `filecache`) on SSD/NVMe. Never store filex metadata or manifest files on user/shared SMB datasets.
- **Deep Architecture & Runbooks:** See [ARCHITECTURE-TRUENAS.md](ARCHITECTURE-TRUENAS.md).
