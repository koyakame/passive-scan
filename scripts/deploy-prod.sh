#!/usr/bin/env bash
# Passive Scan (PS) — manual production deploy for the Prod VM (`ps-prod-backend`).
#
# Run on the Prod VM only, as a user that can reach the Docker socket:
#   bash scripts/deploy-prod.sh
#
# Steps:
#   1. Abort when `backend/.env` is missing — the operator owns that file; this
#      script never creates, prints, or overwrites it.
#   2. Fast-forward the checkout to `origin/main` (no merges, no prompts).
#   3. Rebuild and restart the origin stack (`redis` + `api` + `worker`).
#   4. Poll the API health probe until it answers 200, then print
#      `docker compose ps`.
#
# Container users, networks and published ports keep their current defaults so the
# Cloudflare Tunnel step stays easy to troubleshoot; hardening is a follow-up.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="${REPO_ROOT}/backend"
ENV_FILE="${BACKEND_DIR}/.env"

# The documented public probe path is `/api/v1/health`, while the FastAPI app
# currently mounts the health router at the root (`/healthz`). Try both, in order.
HEALTH_BASE_URL="http://127.0.0.1:8000"
HEALTH_PATHS=("/api/v1/health" "/healthz")
HEALTH_DEADLINE_SECONDS="${HEALTH_DEADLINE_SECONDS:-60}"
HEALTH_POLL_SECONDS="${HEALTH_POLL_SECONDS:-3}"

log() { printf '[deploy-prod] %s\n' "$*"; }
fail() { printf '[deploy-prod] ERROR: %s\n' "$*" >&2; exit 1; }

# --- 1. Environment file guard (never created, never overwritten) -------------
if [[ ! -f "${ENV_FILE}" ]]; then
  fail "backend/.env is missing on this VM. Create it manually from backend/.env.example; this script never creates or overwrites it."
fi
if [[ ! -r "${ENV_FILE}" ]]; then
  fail "backend/.env exists but is not readable by $(id -un). Fix its ownership/permissions manually."
fi

# --- 2. Preconditions --------------------------------------------------------
command -v git >/dev/null 2>&1 || fail "git is not installed."
docker compose version >/dev/null 2>&1 || fail "docker compose v2 is not available."

# --- 3. Fast-forward to origin/main ------------------------------------------
log "fast-forwarding the checkout to origin/main"
git -C "${REPO_ROOT}" pull --ff-only origin main

# --- 4. Rebuild + restart the origin stack -----------------------------------
cd "${BACKEND_DIR}"
log "building and starting redis + api + worker"
docker compose up --build -d

# --- 5. Health verification --------------------------------------------------
# http_status <path>: prints the HTTP status code, or 000 when unreachable.
http_status() {
  local url="${HEALTH_BASE_URL}$1"
  if command -v curl >/dev/null 2>&1; then
    curl --silent --output /dev/null --max-time 5 --write-out '%{http_code}' "${url}" 2>/dev/null || true
    return 0
  fi
  # The minimized host may not ship curl: probe from inside the api container.
  docker compose exec -T api python -c '
import sys
import urllib.error
import urllib.request

try:
    with urllib.request.urlopen(sys.argv[1], timeout=5) as response:
        print(response.status)
except urllib.error.HTTPError as exc:
    print(exc.code)
except Exception:
    print("000")
' "${url}" 2>/dev/null || true
}

log "waiting up to ${HEALTH_DEADLINE_SECONDS}s for a 200 from the API health probe"
deadline=$(( $(date +%s) + HEALTH_DEADLINE_SECONDS ))
healthy_path=""
while [[ -z "${healthy_path}" ]] && (( $(date +%s) < deadline )); do
  for path in "${HEALTH_PATHS[@]}"; do
    status="$(http_status "${path}")"
    if [[ "${status}" == "200" ]]; then
      healthy_path="${path}"
      break
    fi
  done
  [[ -n "${healthy_path}" ]] || sleep "${HEALTH_POLL_SECONDS}"
done

if [[ -z "${healthy_path}" ]]; then
  printf '[deploy-prod] ERROR: no health endpoint answered 200 within %ss.\n' "${HEALTH_DEADLINE_SECONDS}" >&2
  docker compose ps >&2 || true
  docker compose logs --tail=40 api worker >&2 || true
  fail "deployment did not become healthy."
fi

log "health OK: ${HEALTH_BASE_URL}${healthy_path} -> 200"

log "container status"
docker compose ps
