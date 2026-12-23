# 02 — Standalone Docker & Compose Deployments

All Compose manifests live in `deploy/compose/`:

| Manifest | Use Case |
|---|---|
| `deploy/compose/docker-compose.truenas.yml` | Hardened single-container stack: loopback/private port bind, `filex-internal` bridge network, SSD `/data`, unused protocols disabled, no bundled reverse proxy. |
| `deploy/compose/docker-compose.minimal.yml` | Minimal single-container SQLite + local `/srv/files` bind mount. |
| `deploy/compose/docker-compose.full.yml` | Full stack with PostgreSQL, Redis, bundled Caddy (`deploy/compose/Caddyfile`), and opt-in profiles (`drawio`, `versitygw`, `clamav`, `onlyoffice`). |
| `deploy/compose/docker-compose.multi-tenant.yml` | Multi-tenant deployment with inline Caddy for on-demand TLS. |

---

## Option A: Hardened Compose Stack (`docker-compose.truenas.yml`)

1. Copy and edit the template:
   ```bash
   cp deploy/compose/.env.truenas.example deploy/compose/.env.truenas
   chmod 0600 deploy/compose/.env.truenas
   ```
2. Set `FILEX_SECRET_KEYS`, `FILEX_SECRET_KEY`, `FILEX_DATA_DIR` (on SSD/NVMe), `PUID`/`PGID`, `FILEX_PUBLIC_URL`, and `FILEX_TRUSTED_PROXIES`.
3. Validate and start:
   ```bash
   docker compose -f deploy/compose/docker-compose.truenas.yml --env-file deploy/compose/.env.truenas config >/dev/null
   docker compose -f deploy/compose/docker-compose.truenas.yml --env-file deploy/compose/.env.truenas up -d
   ```

---

## Option B: TrueNAS Custom App YAML (Host Path Parity)

If you deploy via TrueNAS **Custom App** YAML (for example, with `/mnt/Server/Apps/data/sure:/data` and `/mnt/Server/medien/people:/mnt/media`):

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

Key deployment rules:
- **Keep `/data` on SSD/NVMe:** SQLite, Bleve search indexes, thumbnails, and upload staging perform poorly on spinning-disk shares and must never live inside user/shared SMB datasets.
- **Keep `no-new-privileges:true`:** The container entrypoint (`docker/entrypoint.sh`) `chown`s `/data` to `PUID:PGID` (`568:568`) and drops privileges before executing `/usr/local/bin/filex`.
- **Align host mount paths (`local` vs. `smb`):**
  - If your `local` storage expects `personA/`, `personB/`, etc. directly under `/mnt/media`, mount `/mnt/Server/medien/people:/mnt/media` (not `/mnt/Server/medien:/mnt/media/people`, which nests `people` at `/mnt/media/people/people`).
  - Note that `FILEX_SMB_ROOT_MOUNT` is **not** a recognized environment variable in `backend/internal/config/config.go` and is ignored if set: `local` storages read their `path` field from the Storage UI, while `smb` storages connect over TCP/445 using `host`, `share`, and `root`.
- **Avoid `environment:` shadowing:** Use `env_file: [/mnt/Server/Apps/data/sure/filex.env]` (`chmod 0600`) and do **not** re-declare `FILEX_SECRET_KEY: ${FILEX_SECRET_KEY:-}` under `environment:`.
- **Disable unused protocols:** `FILEX_S3=0`, `FILEX_DAV=0`, `FILEX_SFTP=0`, `FILEX_FTPS=0`, `FILEX_NFS=0`, `FILEX_PLUGINS_DISABLED=1`, `FILEX_APP_PLUGINS_DISABLED=1`, and `FILEX_COEDIT=0` keep the HTTP/TCP attack surface minimal.
