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
