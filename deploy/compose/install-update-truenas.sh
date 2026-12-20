#!/usr/bin/env bash
# install-update-truenas.sh — Idempotent install & update helper for the pruned
# filex v0.72.0 TrueNAS fork (ADR-001..008).
#
# Checks:
#   1. Existing env file (default: /mnt/Server/Apps/data/sure/filex.env)
#   2. Existing Docker image (default: filex-truenas:latest)
#   3. Local git checkout vs. remote branch HEAD (git fetch + rev-parse)
#
# Non-interactive / CI overrides:
#   ENV_FILE=/path/to/filex.env
#   IMAGE_TAG=filex-truenas:latest
#   BRANCH=main
#   SKIP_BUILD=1          # skip docker build even if commits changed or image missing
#   FORCE_BUILD=1         # rebuild docker image even if HEAD did not advance
#   NONINTERACTIVE=1      # fail instead of prompting if required secrets are missing
#   DOCKERFILE=docker/Dockerfile
#
# TrueNAS Custom App YAML note:
#   Use `env_file: [/mnt/Server/Apps/data/sure/filex.env]` in your TrueNAS Custom
#   App YAML and DO NOT duplicate `FILEX_SECRET_KEY: ${FILEX_SECRET_KEY:-}` in the
#   `environment:` block — an empty `${...}` interpolation shadows `env_file`!

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

ENV_FILE="${ENV_FILE:-/mnt/Server/Apps/data/sure/filex.env}"
IMAGE_TAG="${IMAGE_TAG:-filex-truenas:latest}"
BRANCH="${BRANCH:-main}"
DOCKERFILE="${DOCKERFILE:-docker/Dockerfile}"
SKIP_BUILD="${SKIP_BUILD:-0}"
FORCE_BUILD="${FORCE_BUILD:-0}"
NONINTERACTIVE="${NONINTERACTIVE:-0}"

log()  { printf '[filex-truenas] %s\n' "$*"; }
warn() { printf '[filex-truenas] WARN: %s\n' "$*" >&2; }
die()  { printf '[filex-truenas] ERROR: %s\n' "$*" >&2; exit 1; }

command -v git >/dev/null 2>&1 || die "git is required"
command -v docker >/dev/null 2>&1 || die "docker is required"

cd "$REPO_ROOT"

# ── 1. Check local repo vs. remote HEAD ───────────────────────────────────────
REPO_UPDATED=0
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  LOCAL_HEAD="$(git rev-parse HEAD)"
  log "Local HEAD: ${LOCAL_HEAD:0:12} (branch $(git rev-parse --abbrev-ref HEAD))"
  if git remote get-url origin >/dev/null 2>&1; then
    if git fetch --prune origin "$BRANCH" >/dev/null 2>&1; then
      REMOTE_HEAD="$(git rev-parse "origin/${BRANCH}")"
      if [ "$LOCAL_HEAD" != "$REMOTE_HEAD" ]; then
        log "Update available on origin/${BRANCH}: ${LOCAL_HEAD:0:12} -> ${REMOTE_HEAD:0:12}"
        if [ -n "$(git status --porcelain)" ]; then
          die "Working tree has local changes; commit/stash before pulling origin/${BRANCH}."
        fi
        git pull --ff-only origin "$BRANCH"
        REPO_UPDATED=1
      else
        log "Repository is already up to date with origin/${BRANCH}."
      fi
    else
      warn "Could not fetch origin/${BRANCH}; continuing with local checkout."
    fi
  fi
else
  warn "${REPO_ROOT} is not a git worktree; skipping git update check."
fi

# ── 2. Load existing env file (preserving values) ─────────────────────────────
declare -A ENV_MAP=()
ENV_EXISTS=0
if [ -f "$ENV_FILE" ]; then
  ENV_EXISTS=1
  log "Found existing env file: ${ENV_FILE}"
  while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    line="${raw_line%$'\r'}"
    case "$line" in
      ''|'#'*) continue ;;
    esac
    if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      k="${BASH_REMATCH[1]}"
      v="${BASH_REMATCH[2]}"
      # Strip matching surrounding single or double quotes if present.
      if [[ "$v" =~ ^\"(.*)\"$ ]]; then
        v="${BASH_REMATCH[1]}"
        v="${v//\\\"/\"}"
        v="${v//\\\\/\\}"
      elif [[ "$v" =~ ^\'(.*)\'$ ]]; then
        v="${BASH_REMATCH[1]}"
      fi
      ENV_MAP["$k"]="$v"
    fi
  done < "$ENV_FILE"
else
  log "No existing env file at ${ENV_FILE}; a new 0600 file will be created."
fi

# Allow explicit process environment overrides if provided by caller/CI.
for k in \
  PUID PGID FILEX_PUBLIC_URL FILEX_TRUSTED_PROXIES \
  FILEX_SECRET_KEY FILEX_SECRET_KEYS FILEX_SECRET_KEY_ACTIVE \
  FILEX_REQUIRE_SECRET_KEY FILEX_SMB_PER_USER \
  FILEX_ADMIN_EMAIL FILEX_ADMIN_PASSWORD \
  FILEX_S3 FILEX_DAV FILEX_SFTP FILEX_FTPS FILEX_NFS \
  FILEX_PLUGINS_DISABLED FILEX_APP_PLUGINS_DISABLED FILEX_COEDIT \
  FILEX_LOG_LEVEL FILEX_LOG_FORMAT
do
  if [ -n "${!k+x}" ] && [ -n "${!k}" ]; then
    ENV_MAP["$k"]="${!k}"
  fi
done

prompt_value() {
  local key="$1"
  local prompt_text="$2"
  local default_val="$3"
  local is_secret="${4:-0}"

  if [ -n "${ENV_MAP[$key]:-}" ]; then
    return 0
  fi
  if [ "$NONINTERACTIVE" = "1" ] || [ ! -t 0 ]; then
    if [ -n "$default_val" ]; then
      ENV_MAP["$key"]="$default_val"
      return 0
    fi
    die "Missing required ${key} in non-interactive mode (set ${key} or populate ${ENV_FILE})."
  fi

  local input=""
  if [ "$is_secret" = "1" ]; then
    printf '%s (hidden, Enter to auto-generate 32-byte base64 key): ' "$prompt_text"
    IFS= read -rs input
    printf '\n'
    if [ -z "$input" ]; then
      if command -v openssl >/dev/null 2>&1; then
        input="$(openssl rand -base64 32)"
      else
        input="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
      fi
      log "Generated random 32-byte key for ${key}."
    fi
  else
    if [ -n "$default_val" ]; then
      printf '%s [%s]: ' "$prompt_text" "$default_val"
    else
      printf '%s: ' "$prompt_text"
    fi
    IFS= read -r input
    input="${input:-$default_val}"
  fi
  [ -n "$input" ] || die "${key} cannot be empty."
  ENV_MAP["$key"]="$input"
}

# Prompt only for missing values; existing values are preserved.
prompt_value "PUID" "TrueNAS UID for /data ownership" "568" 0
prompt_value "PGID" "TrueNAS GID for /data ownership" "568" 0
prompt_value "FILEX_PUBLIC_URL" "Public URL (http:// for deferred TLS or https:// behind proxy)" "http://127.0.0.1:5212" 0
prompt_value "FILEX_TRUSTED_PROXIES" "Trusted proxy CIDRs/keywords" "loopback" 0
prompt_value "FILEX_SECRET_KEY" "Master secret key (sealstore + KEK fallback)" "" 1

if [ -z "${ENV_MAP[FILEX_SECRET_KEYS]:-}" ]; then
  ENV_MAP["FILEX_SECRET_KEYS"]="k1:${ENV_MAP[FILEX_SECRET_KEY]}"
fi
ENV_MAP["FILEX_SECRET_KEY_ACTIVE"]="${ENV_MAP[FILEX_SECRET_KEY_ACTIVE]:-k1}"
ENV_MAP["FILEX_REQUIRE_SECRET_KEY"]="${ENV_MAP[FILEX_REQUIRE_SECRET_KEY]:-true}"
ENV_MAP["FILEX_SMB_PER_USER"]="${ENV_MAP[FILEX_SMB_PER_USER]:-true}"

# Hardened protocol & plugin kill switches (ADR-005..008).
ENV_MAP["FILEX_S3"]="${ENV_MAP[FILEX_S3]:-0}"
ENV_MAP["FILEX_DAV"]="${ENV_MAP[FILEX_DAV]:-0}"
ENV_MAP["FILEX_SFTP"]="${ENV_MAP[FILEX_SFTP]:-0}"
ENV_MAP["FILEX_FTPS"]="${ENV_MAP[FILEX_FTPS]:-0}"
ENV_MAP["FILEX_NFS"]="${ENV_MAP[FILEX_NFS]:-0}"
ENV_MAP["FILEX_PLUGINS_DISABLED"]="${ENV_MAP[FILEX_PLUGINS_DISABLED]:-1}"
ENV_MAP["FILEX_APP_PLUGINS_DISABLED"]="${ENV_MAP[FILEX_APP_PLUGINS_DISABLED]:-1}"
ENV_MAP["FILEX_COEDIT"]="${ENV_MAP[FILEX_COEDIT]:-0}"

# ── 3. Write 0600 LF-only env file atomically ─────────────────────────────────
format_env_val() {
  local v="$1"
  v="${v//$'\r'/}"
  if [[ "$v" =~ [[:space:]#\"\'\\$] ]]; then
    v="${v//\\/\\\\}"
    v="${v//\"/\\\"}"
    printf '"%s"' "$v"
  else
    printf '%s' "$v"
  fi
}

ENV_DIR="$(dirname "$ENV_FILE")"
mkdir -p "$ENV_DIR"
TMP_ENV="$(mktemp "${ENV_DIR}/.filex.env.XXXXXX")"
chmod 0600 "$TMP_ENV"

ORDERED_KEYS=(
  PUID PGID
  FILEX_PUBLIC_URL FILEX_TRUSTED_PROXIES
  FILEX_SECRET_KEY FILEX_SECRET_KEYS FILEX_SECRET_KEY_ACTIVE
  FILEX_REQUIRE_SECRET_KEY FILEX_SMB_PER_USER
  FILEX_S3 FILEX_DAV FILEX_SFTP FILEX_FTPS FILEX_NFS
  FILEX_PLUGINS_DISABLED FILEX_APP_PLUGINS_DISABLED FILEX_COEDIT
)

{
  printf '# Managed by install-update-truenas.sh (chmod 0600, LF line endings)\n'
  printf '# Reference this file via `env_file:` in TrueNAS Custom App YAML.\n'
  printf '# Do NOT re-declare FILEX_SECRET_* with empty ${...} defaults in `environment:`.\n\n'
  declare -A SEEN=()
  for k in "${ORDERED_KEYS[@]}"; do
    if [ -n "${ENV_MAP[$k]+x}" ]; then
      printf '%s=%s\n' "$k" "$(format_env_val "${ENV_MAP[$k]}")"
      SEEN["$k"]=1
    fi
  done
  for k in "${!ENV_MAP[@]}"; do
    if [ -z "${SEEN[$k]:-}" ]; then
      printf '%s=%s\n' "$k" "$(format_env_val "${ENV_MAP[$k]}")"
    fi
  done
} > "$TMP_ENV"

mv -f "$TMP_ENV" "$ENV_FILE"
chmod 0600 "$ENV_FILE"
log "Wrote ${ENV_FILE} (mode 0600, ${ENV_EXISTS} pre-existing)."

# ── 4. Gate Docker image build on missing image or new commits ────────────────
IMAGE_EXISTS=0
if docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
  IMAGE_EXISTS=1
fi

if [ "$SKIP_BUILD" = "1" ]; then
  log "SKIP_BUILD=1 set; skipping docker build."
elif [ "$FORCE_BUILD" = "1" ] || [ "$IMAGE_EXISTS" = "0" ] || [ "$REPO_UPDATED" = "1" ]; then
  log "Building Docker image ${IMAGE_TAG} from ${DOCKERFILE}..."
  docker build -t "$IMAGE_TAG" -f "$DOCKERFILE" .
  log "Built ${IMAGE_TAG} successfully."
else
  log "Image ${IMAGE_TAG} already exists and no new commits were pulled; skipping rebuild."
fi

log "Done. Restart your TrueNAS Custom App / compose stack to apply any changes."
