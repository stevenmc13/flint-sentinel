#!/usr/bin/env bash
# Manage Anti-Bypass DNS fw4/UCI rules on GL.iNet Flint 3.
# Usage:
#   ./scripts/anti_bypass_dns.sh --status    # Show current rule state on Flint 3
#   ./scripts/anti_bypass_dns.sh             # Dry-run preview of all 4 protections
#   ./scripts/anti_bypass_dns.sh --apply     # Validate (fw4 check) and apply all 4 protections
#   ./scripts/anti_bypass_dns.sh --remove    # Cleanly remove all Flint-Sentinel anti-bypass rules

set -euo pipefail

MODE="dry-run"
if [[ $# -gt 0 ]]; then
  case "$1" in
    --status) MODE="status" ;;
    --apply) MODE="apply" ;;
    --remove) MODE="remove" ;;
    *)
      echo "Usage: $0 [--status | --apply | --remove]" >&2
      exit 1
      ;;
  esac
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

case "${MODE}" in
  status)
    .venv/bin/python -c "
import asyncio, json
from backend.app.collectors.router_ssh import RouterSSHClient
res = asyncio.run(RouterSSHClient().get_anti_bypass_status())
print(json.dumps(res, indent=2))
"
    ;;
  dry-run)
    .venv/bin/python -c "
from backend.app.collectors.router_ssh import RouterSSHClient
from backend.app.config import settings
cmds = RouterSSHClient.build_anti_bypass_commands(
    router_ip=settings.router_host,
    target_dns_port=3053,
    force_dns=True,
    block_dot=True,
    block_doh_ips=True,
    block_dns_v6=True,
)
print('=== DRY RUN (re-run with --apply to validate with fw4 check and apply) ===')
for c in cmds:
    print(c)
"
    ;;
  apply)
    .venv/bin/python -c "
import asyncio, json
from backend.app.collectors.router_ssh import RouterSSHClient
res = asyncio.run(RouterSSHClient().update_anti_bypass_rules(
    force_dns=True, block_dot=True, block_doh_ips=True, block_dns_v6=True
))
print(json.dumps(res, indent=2))
"
    ;;
  remove)
    .venv/bin/python -c "
import asyncio, json
from backend.app.collectors.router_ssh import RouterSSHClient
res = asyncio.run(RouterSSHClient().update_anti_bypass_rules(
    force_dns=False, block_dot=False, block_doh_ips=False, block_dns_v6=False
))
print(json.dumps(res, indent=2))
"
    ;;
esac
