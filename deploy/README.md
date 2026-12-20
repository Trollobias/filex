# `deploy/` - deployment artifacts

Everything you need to run filex somewhere, grouped by target. The image is
`ghcr.io/brf-tech/filex:vX.Y.Z` (multiarch amd64+arm64; `:latest` tracks the
newest release). Full walkthroughs: [`docs/INSTALLATION.md`](../docs/INSTALLATION.md).

| Directory / file | Target |
|---|---|
| [`compose/`](compose/) | Docker Compose — `docker-compose.truenas.yml` + `.env.truenas.example` (hardened multi-user SMB TrueNAS deployment with unused protocols/features disabled), `docker-compose.minimal.yml` (one container, SQLite), `docker-compose.full.yml` (Postgres + Redis + Caddy + opt-in profiles), and `docker-compose.multi-tenant.yml`. |

Each app-store directory has its own `README.md` with install steps and the
required settings. Common to all of them:

- **`FILEX_PUBLIC_URL`** - the only setting that must match your environment
  (the URL users open; share links, emailed links + SSO redirects are built
  from it). Left at its default, set it after the first sign-in under
  *Admin → Settings → General → Public address* instead.
- **First run** - with an empty user table filex creates `admin@local` with a
  random password printed **once** in the logs (and saved to
  `/data/.first-run.txt`), unless `FILEX_ADMIN_EMAIL`/`FILEX_ADMIN_PASSWORD`
  preset it. ⚠ Those two are a first-boot seed: used only when the database
  has no users yet; later changes are ignored, with a warning in the log
  (reset with `filex admin random-password`).
- **Volumes** - `/data` (DB, search index, thumbnail cache) and a files folder
  (default `/srv/files`, seeded as the first storage when
  `FILEX_DEFAULT_STORAGE_DRIVER=local`). Since 0.61 that storage uses live
  watching: a file written into the folder without filex shows up when its
  folder is opened, not at the next scan
  ([STORAGE.md](../docs/STORAGE.md#which-mode-a-new-storage-gets)).

## Legacy files (example.com demo deploy)

`demo-fm.example.com.compose.yml`, `Caddyfile.demo-fm.example.com`,
`nginx.demo-fm.example.com.conf`, `keycloak-client-filex.json` and `.env.example`
are the original demo-fm.example.com single-instance deploy artifacts - kept for
that environment, not templates for new installs.
