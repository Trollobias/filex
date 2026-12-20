# 01 — Quick Start, Install Script & Environment Variables

## Install & Update Helper (`install-update-truenas.sh`)

Run the idempotent install/update helper from the repository root:

```bash
./deploy/compose/install-update-truenas.sh
```

What the script checks and does:
1. **Git checkout vs. remote:** Runs `git fetch --prune origin <BRANCH>` and compares local `HEAD` with `origin/<BRANCH>`. It pulls fast-forward updates only when new commits are available and the working tree is clean.
2. **Existing env file:** Reads `ENV_FILE` (default: `/mnt/Server/Apps/data/sure/filex.env`) and preserves all existing values. It prompts interactively only for missing values, using hidden input (or auto-generating a 32-byte base64 key on Enter) for `FILEX_SECRET_KEY`.
3. **Atomic `0600` LF-only write:** Writes the updated env file atomically with mode `0600` and Unix LF line endings.
4. **Gated Docker build:** Checks `docker image inspect <IMAGE_TAG>` (default: `filex-truenas:latest`) and runs `docker build` from `docker/Dockerfile` only if the image is missing, new commits were pulled, or `FORCE_BUILD=1` is set.

### Non-Interactive / CI Overrides

```bash
NONINTERACTIVE=1 SKIP_BUILD=1 \
  ENV_FILE=/mnt/Server/Apps/data/sure/filex.env \
  IMAGE_TAG=filex-truenas:latest \
  BRANCH=main \
  ./deploy/compose/install-update-truenas.sh
```

Supported script flags: `ENV_FILE`, `IMAGE_TAG`, `BRANCH`, `DOCKERFILE`, `SKIP_BUILD=1`, `FORCE_BUILD=1`, `NONINTERACTIVE=1`.

> [!IMPORTANT]
> **Avoid `environment:` shadowing in Compose / TrueNAS Custom App YAML:** When loading secrets via `env_file:`, do **not** also declare `FILEX_SECRET_KEY: ${FILEX_SECRET_KEY:-}` or `FILEX_SECRET_KEYS: ${FILEX_SECRET_KEYS:-}` under `environment:`. Compose `environment:` overrides `env_file:`, so an empty `${...}` interpolation erases the key and causes startup to fail when `FILEX_REQUIRE_SECRET_KEY=true`.

---

## Complete Environment Variable Map

All runtime variables below are verified against `backend/internal/config/config.go`, `docker/entrypoint.sh`, `docker/Dockerfile`, and `deploy/compose/docker-compose.truenas.yml`.

> **Note on listen address:** `filex` uses `FILEX_LISTEN` (not `FILEX_PORT` or `FILEX_HOST`, which do not exist in `config.go`). `FILEX_BIND_ADDR` is a Docker Compose host-port mapping variable used only in `docker-compose.truenas.yml`.

### Build & Container Runtime

| Variable | Scope | Purpose | When to Set | Recommended / Safe Value |
|---|---|---|---|---|
| `NODE_OPTIONS` | Build (`Dockerfile`) | Node heap budget for `vue-tsc` + `vite build` | Local/CI image builds | `--max-old-space-size=4096` |
| `PUID` | Container (`entrypoint.sh`) | Numeric UID owning `/data` before dropping root | Always on NAS/Linux hosts | `568` (or dataset owner UID) |
| `PGID` | Container (`entrypoint.sh`) | Numeric GID owning `/data` before dropping root | Always on NAS/Linux hosts | `568` (or dataset owner GID) |
| `FILEX_DATA_DIR` | Runtime + `entrypoint.sh` | Path for SQLite DB, Bleve index, thumbs, upload staging, `.first-run.txt` | Only if overriding `/data` | `/data` (SSD/NVMe only) |
| `FILEX_LISTEN` | Runtime (`config.go`) | HTTP listen address (`host:port` or `:port`) | Custom internal port/bind | `:5212` |
| `FILEX_BIND_ADDR` | Compose (`docker-compose.truenas.yml`) | Host `ip:port` mapped to container `:5212` | Compose deployments | `127.0.0.1:5212` (or WG IP) |

### Security, Vault, Proxy & Authentication

| Variable | Scope | Purpose | When to Set | Recommended / Safe Value |
|---|---|---|---|---|
| `FILEX_SECRET_KEY` | Secret (`config.go`, `sealstore`) | Master AES-256 key for `storages.config_json`, TOTP, SMTP, OIDC, webhooks, and KEK fallback (`kid=default`) | Always in production | 32-byte `openssl rand -base64 32` |
| `FILEX_SECRET_KEYS` | Secret (`config.go`, `secretbox`) | Comma-separated `kid:key` KEK ring for `user_smb_credentials` | Always for per-user SMB / rotation | `k1:<base64-32B-key>` |
| `FILEX_SECRET_KEY_ACTIVE` | Runtime (`config.go`) | Active `kid` from `FILEX_SECRET_KEYS` used for new/rotated DEKs | When `FILEX_SECRET_KEYS` is set | `k1` |
| `FILEX_REQUIRE_SECRET_KEY` | Runtime (`config.go`) | Hard-fails startup if no valid KEK is loaded | Always in production | `true` |
| `FILEX_SMB_PER_USER` | Runtime (`config.go`) | Enforces startup key check for per-user SMB mode | Shared SMB datasets | `true` |
| `FILEX_PUBLIC_URL` | Runtime (`config.go`) | External browser origin; drives share links, OIDC callbacks, and `https://` `Secure` cookie flag | Always | `http://127.0.0.1:5212` or `https://files.example` |
| `FILEX_TRUSTED_PROXIES` | Runtime (`config.go`) | CIDRs or `auto`/`loopback`/`private`/`link-local`/`none` allowed to supply `X-Forwarded-*` | Always | `loopback` (or exact proxy CIDR) |
| `FILEX_FRAME_ANCESTORS` | Runtime (`config.go`) | Extra origins allowed in `CSP: frame-ancestors 'self' ...` | Only if embedding UI | `""` |
| `FILEX_CORS_ALLOWED_ORIGINS` | Runtime (`config.go`) | Trusted cross-origin callers for CORS + Origin guard | Only for external frontends | `""` |
| `FILEX_COOKIE_DOMAIN` | Runtime (`config.go`) | Cookie `Domain` attribute | Multi-subdomain SSO only | `""` (host-only cookie) |
| `FILEX_AUTH_DRIVERS` | Runtime (`config.go`) | Enabled login drivers (`local`, `ldap`, `oidc`, `proxyheader`, `pam`, `windows`) | Restricting login methods | `local` or `local,ldap` |
| `FILEX_AUTH_RECOVERY_LOGIN` | Runtime (`config.go`) | Keeps local recovery login active when `local` is omitted | OIDC-only deployments | `true` |
| `FILEX_ADMIN_EMAIL` | Boot seed (`config.go`) | First-boot admin email (ignored once users exist) | Optional automated boot | `admin@local` |
| `FILEX_ADMIN_PASSWORD` | Boot seed (`config.go`) | First-boot admin password (ignored once users exist) | Optional automated boot | Empty (use `.first-run.txt`) |

### Database, Search, Thumbnails, Logging & Protocol Kill Switches

| Variable | Scope | Purpose | Recommended Value |
|---|---|---|---|
| `FILEX_DB_DRIVER` / `FILEX_DB_DSN` | Runtime (`config.go`) | Database backend (`sqlite`, `postgres`, `mysql`) and DSN | `sqlite` (default in `/data`) |
| `FILEX_SEARCH_ENABLED` | Runtime (`config.go`) | Enable/disable Bleve search index | `true` |
| `FILEX_SEARCH_MEMORY_PERCENT` | Runtime (`config.go`) | Bleve indexing memory budget percentage | Default |
| `FILEX_THUMBS_ENABLED` | Runtime (`config.go`) | Enable/disable thumbnail generation (bounded to 4 workers) | `true` |
| `FILEX_LOG_LEVEL` / `FILEX_LOG_FORMAT` | Runtime (`config.go`) | Log level (`info`/`debug`/`warn`/`error`) and format (`text`/`json`) | `info` / `json` |
| `FILEX_S3` | Runtime (`config.go`) | S3-compatible endpoint (`/s3`, default ON) | `0` (disabled unless needed) |
| `FILEX_DAV` | Runtime (`config.go`) | WebDAV endpoint (`/dav`, default ON) | `0` (disabled unless needed) |
| `FILEX_SFTP` | Runtime (`config.go`) | SFTP server (default OFF) | `0` |
| `FILEX_FTPS` | Runtime (`config.go`) | FTP/FTPS server (default OFF) | `0` |
| `FILEX_NFS` | Runtime (`config.go`) | NFSv3 server (default OFF) | `0` |
| `FILEX_PLUGINS_DISABLED` | Runtime (`config.go`) | Disable out-of-process storage plugin subprocesses | `1` |
| `FILEX_APP_PLUGINS_DISABLED` | Runtime (`config.go`) | Disable in-process WebAssembly app plugins | `1` |
| `FILEX_COEDIT` | Runtime (`config.go`) | Collaborative editing relay (default ON) | `0` |
| `FILEX_ONLYOFFICE_URL` / `FILEX_DRAWIO_URL` | Runtime (`config.go`) | External document/diagram editor URLs | `""` (disabled) |
