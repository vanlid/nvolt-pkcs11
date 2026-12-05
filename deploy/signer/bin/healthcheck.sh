#!/usr/bin/env bash
# Healthy when the trigger stream is alive (a line, e.g. ntfy's 45 s keepalive,
# arrived within STREAM_IDLE_TIMEOUT + 30 s) OR the last completed check (vault
# decrypt + release listing) is younger than FALLBACK_INTERVAL + 2 h (26 h by
# default: the daily fallback check, with slack). Unhealthy means: neither,
# i.e. a vault/token/network problem; see `docker compose logs`.
set -euo pipefail
# shellcheck source=/dev/null
. "${SIGNER_CONF:-/etc/signer/signer.conf}"
state=${STATE_DIR:-/data/state}
age() { echo $(( $(date +%s) - $(stat -c %Y "$1") )); }
msg=""
if [ -f "$state/stream.alive" ]; then
  a=$(age "$state/stream.alive")
  if [ "$a" -le $(( ${STREAM_IDLE_TIMEOUT:-150} + 30 )) ]; then echo "trigger stream alive (last line ${a}s ago)"; exit 0; fi
  msg="trigger stream silent for ${a}s; "
fi
if [ -f "$state/heartbeat" ]; then
  a=$(age "$state/heartbeat")
  max=$(( ${FALLBACK_INTERVAL:-86400} + 7200 ))
  if [ "$a" -le "$max" ]; then echo "${msg}last completed check ${a}s ago"; exit 0; fi
  echo "${msg}last completed check ${a}s ago (> ${max}s)"; exit 1
fi
echo "${msg}no completed check yet"
exit 1
