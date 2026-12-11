#!/usr/bin/env bash
# Launch Flint Sentinel using APP_HOST, APP_PORT, and optional SSL settings from .env.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

if [[ -f "${PROJECT_ROOT}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${PROJECT_ROOT}/.env"
  set +a
fi

APP_HOST="${APP_HOST:-127.0.0.1}"
APP_PORT="${APP_PORT:-8080}"
SSL_ENABLED="${SSL_ENABLED:-false}"
SSL_CERTFILE="${SSL_CERTFILE:-data/certs/sentinel.crt}"
SSL_KEYFILE="${SSL_KEYFILE:-data/certs/sentinel.key}"

UVICORN_BIN="${PROJECT_ROOT}/.venv/bin/uvicorn"
if [[ ! -x "${UVICORN_BIN}" ]]; then
  echo "ERROR: uvicorn not found at ${UVICORN_BIN}" >&2
  exit 1
fi

ARGS=(backend.app.main:app --host "${APP_HOST}" --port "${APP_PORT}")
SCHEME="http"

SSL_LOWER="$(echo "${SSL_ENABLED}" | tr '[:upper:]' '[:lower:]')"
if [[ "${SSL_LOWER}" == "true" || "${SSL_LOWER}" == "1" || "${SSL_LOWER}" == "yes" ]]; then
  [[ "${SSL_CERTFILE}" != /* ]] && SSL_CERTFILE="${PROJECT_ROOT}/${SSL_CERTFILE}"
  [[ "${SSL_KEYFILE}" != /* ]] && SSL_KEYFILE="${PROJECT_ROOT}/${SSL_KEYFILE}"
  if [[ ! -f "${SSL_CERTFILE}" || ! -f "${SSL_KEYFILE}" ]]; then
    "${SCRIPT_DIR}/generate_tls_cert.sh"
  fi
  ARGS+=(--ssl-certfile "${SSL_CERTFILE}" --ssl-keyfile "${SSL_KEYFILE}")
  SCHEME="https"
fi

echo "Starting Flint Sentinel on ${SCHEME}://${APP_HOST}:${APP_PORT} ..."
exec "${UVICORN_BIN}" "${ARGS[@]}"
