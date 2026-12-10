#!/usr/bin/env bash
# Strictly READ-ONLY audit script for GL.iNet Flint 3 (GL-BE9300).
# Makes zero changes to the router; collects baseline info needed for Flint Sentinel.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -f "${PROJECT_ROOT}/.env" ]]; then
  # Load only non-comment KEY=VALUE lines safely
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

if [[ ! -f "${ROUTER_SSH_KEY_PATH}" ]]; then
  echo "ERROR: SSH key not found at ${ROUTER_SSH_KEY_PATH}" >&2
  echo "Generate it first with: ssh-keygen -t ed25519 -f \"${ROUTER_SSH_KEY_PATH}\" -C \"flint-sentinel\"" >&2
  exit 1
fi

echo "=== Flint 3 Read-Only Audit (${ROUTER_SSH_USER}@${ROUTER_HOST}:${ROUTER_SSH_PORT}) ==="

ssh -i "${ROUTER_SSH_KEY_PATH}" \
    -p "${ROUTER_SSH_PORT}" \
    -o IdentitiesOnly=yes \
    -o BatchMode=yes \
    -o ConnectTimeout=8 \
    "${ROUTER_SSH_USER}@${ROUTER_HOST}" 'sh -s' <<'EOF'
echo "--- 1. Firmware & Kernel ---"
cat /etc/glversion 2>/dev/null || true
cat /etc/openwrt_release 2>/dev/null || true
uname -a

echo ""
echo "--- 2. Memory & Storage ---"
free -m
df -h / /overlay /tmp 2>/dev/null || df -h

echo ""
echo "--- 3. Firewall Backend ---"
command -v nft >/dev/null && nft --version || echo "nft: not installed"
command -v fw4 >/dev/null && echo "fw4: present" || echo "fw4: not present"
command -v iptables >/dev/null && iptables --version || echo "iptables: not installed"
echo "Firewall zones:"
uci show firewall 2>/dev/null | grep -E "\.name=|\.network=|\.input=|\.output=|\.forward=" || true

echo ""
echo "--- 4. Syslog & System Logging ---"
uci show system 2>/dev/null | grep -E "log_|conloglevel|cronloglevel" || true
ps w | grep -E "logd|syslog|rsyslog" | grep -v grep || true

echo ""
echo "--- 5. Network Interfaces & Bridges (no secrets) ---"
ip -br addr
echo "Bridges/VLANs:"
bridge vlan show 2>/dev/null || true

echo ""
echo "--- 6. AdGuard Home Status (credentials excluded) ---"
ps w | grep -i adguard | grep -v grep || echo "AdGuard Home process not running"
if [ -f /etc/AdGuardHome/config.yaml ]; then
  echo "Config path: /etc/AdGuardHome/config.yaml"
  grep -E "^(bind_host|bind_port|http:|  address:|dns:|  port:)" /etc/AdGuardHome/config.yaml | head -n 20 || true
fi
netstat -tulpn 2>/dev/null | grep -iE "adguard|dnsmasq|dropbear|uhttpd|nginx" || ss -tulpn 2>/dev/null | grep -iE "adguard|dnsmasq|dropbear|uhttpd|nginx" || true

echo ""
echo "--- 7. Active Clients Summary (Counts Only) ---"
printf "DHCP leases: "
wc -l < /tmp/dhcp.leases 2>/dev/null || echo "0"
printf "ARP/Neighbor entries: "
ip neigh | wc -l

echo ""
echo "--- 8. Dropbear SSH Settings ---"
uci show dropbear 2>/dev/null || true

echo ""
echo "--- 9. Useful Packages Check ---"
for pkg in tcpdump conntrack banip softflowd syslog-ng nftables; do
  if opkg list-installed 2>/dev/null | grep -q "^${pkg} "; then
    echo "installed: ${pkg}"
  else
    echo "not installed: ${pkg}"
  fi
done
EOF
