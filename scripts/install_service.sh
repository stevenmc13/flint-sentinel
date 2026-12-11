#!/usr/bin/env bash
# Install, manage, or remove Flint Sentinel as an auto-starting background service.
# Supports macOS (launchd LaunchAgent) and Linux (systemd user service).
#
# Usage:
#   ./scripts/install_service.sh              # Dry-run: preview generated service config
#   ./scripts/install_service.sh --apply      # Install and start the background service
#   ./scripts/install_service.sh --restart    # Restart the installed service
#   ./scripts/install_service.sh --status     # Check service status and recent logs
#   ./scripts/install_service.sh --uninstall  # Stop and remove the service

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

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
[[ "${SSL_CERTFILE}" != /* ]] && SSL_CERTFILE="${PROJECT_ROOT}/${SSL_CERTFILE}"
[[ "${SSL_KEYFILE}" != /* ]] && SSL_KEYFILE="${PROJECT_ROOT}/${SSL_KEYFILE}"
SSL_LOWER="$(echo "${SSL_ENABLED}" | tr '[:upper:]' '[:lower:]')"
USE_SSL=0
if [[ "${SSL_LOWER}" == "true" || "${SSL_LOWER}" == "1" || "${SSL_LOWER}" == "yes" ]]; then
  USE_SSL=1
fi
SCHEME="$([[ "${USE_SSL}" -eq 1 ]] && echo "https" || echo "http")"
UVICORN_BIN="${PROJECT_ROOT}/.venv/bin/uvicorn"
LOG_DIR="${PROJECT_ROOT}/data/logs"
ACTION="${1:-dry-run}"
OS_NAME="$(uname -s)"

LAUNCHD_LABEL="com.flintsentinel.server"
LAUNCHD_PLIST="${HOME}/Library/LaunchAgents/${LAUNCHD_LABEL}.plist"

SYSTEMD_NAME="flint-sentinel.service"
SYSTEMD_UNIT="${HOME}/.config/systemd/user/${SYSTEMD_NAME}"

usage() {
  echo "Usage: $0 [--apply | --restart | --status | --uninstall]"
  echo "  (no flags)   Dry-run preview of generated service configuration"
  echo "  --apply      Install and start Flint Sentinel as a background service"
  echo "  --restart    Restart the running Flint Sentinel service"
  echo "  --status     Show service status and tail recent log lines"
  echo "  --uninstall  Stop and remove the background service"
}

render_launchd_plist() {
  local ssl_args=""
  if [[ "${USE_SSL}" -eq 1 ]]; then
    ssl_args="    <string>--ssl-certfile</string>
    <string>${SSL_CERTFILE}</string>
    <string>--ssl-keyfile</string>
    <string>${SSL_KEYFILE}</string>"
  fi
  cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LAUNCHD_LABEL}</string>
  <key>WorkingDirectory</key>
  <string>${PROJECT_ROOT}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${UVICORN_BIN}</string>
    <string>backend.app.main:app</string>
    <string>--host</string>
    <string>${APP_HOST}</string>
    <string>--port</string>
    <string>${APP_PORT}</string>
${ssl_args}
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>PYTHONUNBUFFERED</key>
    <string>1</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/sentinel.out.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/sentinel.err.log</string>
</dict>
</plist>
EOF
}

render_systemd_unit() {
  local ssl_flags=""
  if [[ "${USE_SSL}" -eq 1 ]]; then
    ssl_flags=" --ssl-certfile ${SSL_CERTFILE} --ssl-keyfile ${SSL_KEYFILE}"
  fi
  cat <<EOF
[Unit]
Description=Flint Sentinel Home Network Security Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${PROJECT_ROOT}
ExecStart=${UVICORN_BIN} backend.app.main:app --host ${APP_HOST} --port ${APP_PORT}${ssl_flags}
Environment=PYTHONUNBUFFERED=1
Restart=on-failure
RestartSec=5
StandardOutput=append:${LOG_DIR}/sentinel.out.log
StandardError=append:${LOG_DIR}/sentinel.err.log

[Install]
WantedBy=default.target
EOF
}

check_venv() {
  if [[ ! -x "${UVICORN_BIN}" ]]; then
    echo "ERROR: uvicorn not found at ${UVICORN_BIN}" >&2
    echo "Create the venv first: python3 -m venv .venv && .venv/bin/pip install -r backend/requirements.txt" >&2
    exit 1
  fi
}

case "${ACTION}" in
  -h|--help)
    usage
    exit 0
    ;;
  dry-run)
    echo "=== Flint Sentinel Background Service Dry-Run (${OS_NAME}) ==="
    if [[ "${OS_NAME}" == "Darwin" ]]; then
      echo "Target file: ${LAUNCHD_PLIST}"
      echo "Logs:        ${LOG_DIR}/sentinel.{out,err}.log"
      echo ""
      render_launchd_plist
    elif [[ "${OS_NAME}" == "Linux" ]]; then
      echo "Target file: ${SYSTEMD_UNIT}"
      echo "Logs:        ${LOG_DIR}/sentinel.{out,err}.log"
      echo ""
      render_systemd_unit
    else
      echo "Unsupported OS: ${OS_NAME}" >&2
      exit 1
    fi
    echo ""
    echo "Re-run with --apply to install and start the service."
    ;;
  --apply)
    check_venv
    mkdir -p "${LOG_DIR}"
    if [[ "${USE_SSL}" -eq 1 && ( ! -f "${SSL_CERTFILE}" || ! -f "${SSL_KEYFILE}" ) ]]; then
      "${SCRIPT_DIR}/generate_tls_cert.sh"
    fi
    if [[ "${OS_NAME}" == "Darwin" ]]; then
      mkdir -p "$(dirname "${LAUNCHD_PLIST}")"
      render_launchd_plist > "${LAUNCHD_PLIST}"
      UID_NUM="$(id -u)"
      launchctl bootout "gui/${UID_NUM}/${LAUNCHD_LABEL}" 2>/dev/null || true
      launchctl bootstrap "gui/${UID_NUM}" "${LAUNCHD_PLIST}"
      launchctl kickstart -k "gui/${UID_NUM}/${LAUNCHD_LABEL}" 2>/dev/null || true
      echo "Installed & started launchd service: ${LAUNCHD_LABEL}"
      echo "URL:  ${SCHEME}://${APP_HOST}:${APP_PORT}"
      echo "Logs: ${LOG_DIR}/sentinel.err.log"
    elif [[ "${OS_NAME}" == "Linux" ]]; then
      mkdir -p "$(dirname "${SYSTEMD_UNIT}")"
      render_systemd_unit > "${SYSTEMD_UNIT}"
      systemctl --user daemon-reload
      systemctl --user enable --now "${SYSTEMD_NAME}"
      echo "Installed & started systemd user service: ${SYSTEMD_NAME}"
      echo "Tip: run 'sudo loginctl enable-linger $USER' to start at boot before login."
      echo "URL:  ${SCHEME}://${APP_HOST}:${APP_PORT}"
    else
      echo "Unsupported OS: ${OS_NAME}" >&2
      exit 1
    fi
    ;;
  --restart)
    if [[ "${OS_NAME}" == "Darwin" ]]; then
      UID_NUM="$(id -u)"
      launchctl kickstart -k "gui/${UID_NUM}/${LAUNCHD_LABEL}"
      echo "Restarted ${LAUNCHD_LABEL}"
    elif [[ "${OS_NAME}" == "Linux" ]]; then
      systemctl --user restart "${SYSTEMD_NAME}"
      echo "Restarted ${SYSTEMD_NAME}"
    else
      echo "Unsupported OS: ${OS_NAME}" >&2
      exit 1
    fi
    ;;
  --status)
    if [[ "${OS_NAME}" == "Darwin" ]]; then
      UID_NUM="$(id -u)"
      launchctl print "gui/${UID_NUM}/${LAUNCHD_LABEL}" 2>&1 | grep -E "state =|pid =|last exit code" || echo "Service ${LAUNCHD_LABEL} is not loaded."
    elif [[ "${OS_NAME}" == "Linux" ]]; then
      systemctl --user status "${SYSTEMD_NAME}" --no-pager || true
    fi
    if [[ -f "${LOG_DIR}/sentinel.err.log" ]]; then
      echo ""
      echo "--- Recent log lines (${LOG_DIR}/sentinel.err.log) ---"
      tail -n 15 "${LOG_DIR}/sentinel.err.log"
    fi
    ;;
  --uninstall)
    if [[ "${OS_NAME}" == "Darwin" ]]; then
      UID_NUM="$(id -u)"
      launchctl bootout "gui/${UID_NUM}/${LAUNCHD_LABEL}" 2>/dev/null || true
      rm -f "${LAUNCHD_PLIST}"
      echo "Stopped and removed ${LAUNCHD_PLIST}"
    elif [[ "${OS_NAME}" == "Linux" ]]; then
      systemctl --user disable --now "${SYSTEMD_NAME}" 2>/dev/null || true
      rm -f "${SYSTEMD_UNIT}"
      systemctl --user daemon-reload
      echo "Stopped and removed ${SYSTEMD_UNIT}"
    else
      echo "Unsupported OS: ${OS_NAME}" >&2
      exit 1
    fi
    ;;
  *)
    usage >&2
    exit 1
    ;;
esac
