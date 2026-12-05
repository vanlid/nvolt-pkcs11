#!/usr/bin/env bash
# Healthy when a full pass (vault decrypt + release listing) finished within
# 3 intervals. Unhealthy means: vault/token/network problem, see `docker compose logs`.
set -euo pipefail
# shellcheck source=/dev/null
. "${SIGNER_CONF:-/etc/signer/signer.conf}"
hb=${STATE_DIR:-/data/state}/heartbeat
[ -f "$hb" ] || { echo "no completed pass yet"; exit 1; }
age=$(( $(date +%s) - $(stat -c %Y "$hb") ))
max=$(( 3 * ${INTERVAL:-300} + 120 ))
if [ "$age" -gt "$max" ]; then echo "last completed pass ${age}s ago (> ${max}s)"; exit 1; fi
echo "last completed pass ${age}s ago"
