#!/usr/bin/env bash
# Container entrypoint: the root fs is read-only; HOME, TMPDIR and the gh/XDG
# dirs live on the /work tmpfs and are recreated on every start.
set -euo pipefail
mkdir -p "$HOME" "$TMPDIR" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME" "$GH_CONFIG_DIR"
umask 077
mkdir -p "${STATE_DIR:-/data/state}"
exec "$@"
