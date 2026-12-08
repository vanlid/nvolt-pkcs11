#!/bin/sh
# Point this clone/worktree at the committed hooks in .githooks (idempotent).
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
current=$(git config --get core.hooksPath || true)
if [ "$current" = ".githooks" ]; then
	echo "core.hooksPath already set to .githooks (nothing to do)"
else
	git config core.hooksPath .githooks
	echo "set core.hooksPath=.githooks (was: ${current:-unset}); pre-commit runs scripts/check-build-tags.sh --staged"
fi
chmod +x .githooks/pre-commit scripts/check-build-tags.sh
