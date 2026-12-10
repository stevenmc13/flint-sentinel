#!/usr/bin/env bash
# Helper to enable remote syslog forwarding on the Flint 3 -> Flint Sentinel host.
# Usage: ./scripts/enable_syslog.sh <THIS_MAC_OR_SERVER_LAN_IP> [PORT=5514]
# Pass --apply to actually apply changes; without --apply it runs as a dry-run preview.

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <SENTINEL_HOST_LAN_IP> [PORT=5514] [--apply]" >&2
  exit 1
fi

TARGET_IP="$1"
TARGET_PORT="5514"
APPLY="0"

shift
for arg in "$@"; do
  if [[ "$arg" == "--apply" ]]; then
    APPLY="1"
  elif [[ "$arg" =~ ^[0-9]+$ ]]; then
    TARGET_PORT="$arg"
  fi
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [[ -f "${PROJECT_ROOT}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${PROJECT_ROOT}/.env"
  set +a
fi

ROUTER_HOST="${ROUTER_HOST:-192.168.8.1}"
ROUTER_SSH_PORT="${ROUTER_SSH_PORT:-22}"
ROUTER_SSH_USER="${ROUTER_SSH_USER:-root}"
ROUTER_SSH_KEY_PATH="${ROUTER_SSH_KEY_PATH:-$HOME/.ssh/flint3_sentinel_ed25519}"
ROUTER_SSH_KEY_PATH="${ROUTER_SSH_KEY_PATH/#\~/$HOME}"

REMOTE_CMDS="
uci set system.@system[0].log_ip='${TARGET_IP}'
uci set system.@system[0].log_port='${TARGET_PORT}'
uci set system.@system[0].log_proto='udp'
uci set system.@system[0].log_remote='1'
uci commit system
/etc/init.d/log restart

# Also enable firewall reject/drop logging on wan, guest, and iot zones
uci set firewall.@zone[1].log='1'
uci set firewall.@zone[2].log='1'
uci set firewall.@zone[4].log='1'
uci commit firewall
/etc/init.d/firewall reload
"

if [[ "${APPLY}" != "1" ]]; then
  echo "=== DRY RUN (add --apply to execute on ${ROUTER_HOST}) ==="
  echo "${REMOTE_CMDS}"
  exit 0
fi

echo "Applying remote syslog (${TARGET_IP}:${TARGET_PORT}) & zone drop logging on ${ROUTER_HOST}..."
ssh -i "${ROUTER_SSH_KEY_PATH}" \
    -p "${ROUTER_SSH_PORT}" \
    -o IdentitiesOnly=yes \
    -o BatchMode=yes \
    "${ROUTER_SSH_USER}@${ROUTER_HOST}" "${REMOTE_CMDS}"

echo "Done! Flint 3 is now streaming syslog to ${TARGET_IP}:${TARGET_PORT}."
