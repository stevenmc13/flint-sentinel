#!/usr/bin/env bash
# Generate a self-signed TLS certificate for Flint Sentinel with SANs for localhost and your LAN IP.
#
# Usage:
#   ./scripts/generate_tls_cert.sh                     # Auto-detect LAN IP
#   ./scripts/generate_tls_cert.sh 192.168.8.166       # Explicit LAN IP (or multiple IPs)
#   ./scripts/generate_tls_cert.sh --force             # Overwrite existing certificate

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CERT_DIR="${PROJECT_ROOT}/data/certs"
CERT_FILE="${CERT_DIR}/sentinel.crt"
KEY_FILE="${CERT_DIR}/sentinel.key"

FORCE=0
EXTRA_IPS=()

for arg in "$@"; do
  if [[ "${arg}" == "--force" ]]; then
    FORCE=1
  else
    EXTRA_IPS+=("${arg}")
  fi
done

if [[ -f "${CERT_FILE}" && -f "${KEY_FILE}" && "${FORCE}" -eq 0 ]]; then
  echo "TLS certificate already exists:"
  echo "  Cert: ${CERT_FILE}"
  echo "  Key:  ${KEY_FILE}"
  echo "Pass --force to regenerate."
  exit 0
fi

mkdir -p "${CERT_DIR}"

# Auto-detect local LAN IPv4 addresses
DETECTED_IPS=()
if command -v ipconfig >/dev/null 2>&1; then
  for iface in en0 en1 en2 en3; do
    ip="$(ipconfig getifaddr "${iface}" 2>/dev/null || true)"
    [[ -n "${ip}" ]] && DETECTED_IPS+=("${ip}")
  done
elif command -v hostname >/dev/null 2>&1; then
  for ip in $(hostname -I 2>/dev/null || true); do
    [[ "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && DETECTED_IPS+=("${ip}")
  done
fi

SAN_ENTRIES=("DNS:localhost" "IP:127.0.0.1")
HOST_SHORT="$(hostname -s 2>/dev/null || true)"
if [[ -n "${HOST_SHORT}" ]]; then
  SAN_ENTRIES+=("DNS:${HOST_SHORT}" "DNS:${HOST_SHORT}.local")
fi

add_ip_san() {
  local candidate="$1"
  [[ -z "${candidate}" ]] && return
  local entry="IP:${candidate}"
  for existing in "${SAN_ENTRIES[@]}"; do
    [[ "${existing}" == "${entry}" ]] && return
  done
  SAN_ENTRIES+=("${entry}")
}

for ip in "${DETECTED_IPS[@]:-}"; do
  add_ip_san "${ip}"
done
for ip in "${EXTRA_IPS[@]:-}"; do
  add_ip_san "${ip}"
done

SAN_CSV="$(IFS=,; echo "${SAN_ENTRIES[*]}")"

openssl req -x509 \
  -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes \
  -keyout "${KEY_FILE}" \
  -out "${CERT_FILE}" \
  -days 825 \
  -subj "/CN=Flint Sentinel" \
  -addext "subjectAltName=${SAN_CSV}" \
  -addext "basicConstraints=CA:FALSE" \
  -addext "keyUsage=digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth"

chmod 600 "${KEY_FILE}"
chmod 644 "${CERT_FILE}"

echo "Generated self-signed TLS certificate:"
echo "  Cert: ${CERT_FILE}"
echo "  Key:  ${KEY_FILE}"
echo "  SANs: ${SAN_CSV}"
