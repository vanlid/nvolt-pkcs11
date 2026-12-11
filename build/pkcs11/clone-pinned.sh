#!/usr/bin/env bash
# clone-pinned.sh: clone_pinned, sourced by build-module.sh (M2 of the rc1
# review: the wolf sources are pinned by commit next to each tag, so a moved
# or replaced upstream tag stops the build instead of building other code).
#
#   clone_pinned NAME URL TAG COMMIT DIR
#
# Shallow-clones TAG of URL into DIR, then requires HEAD to be exactly COMMIT
# (40 lowercase hex, from versions.env; .github/scripts/wolf-pins.sh writes
# tag and commit together). Any mismatch: an error naming both, exit 1.
# Test: build/pkcs11/test-clone-pinned.sh. Bash 3.2 compatible.

clone_pinned() {
  local name=$1 url=$2 tag=$3 commit=$4 dir=$5 head
  if [[ ! $commit =~ ^[0-9a-f]{40}$ ]]; then
    echo "clone_pinned: $name: pinned commit '$commit' is not 40 lowercase hex (versions.env needs ${name}'s commit next to its tag)" >&2
    exit 1
  fi
  git clone --depth 1 --branch "$tag" "$url" "$dir" >&2
  head=$(git -C "$dir" rev-parse HEAD)
  if [ "$head" != "$commit" ]; then
    echo "clone_pinned: $name $tag is at $head, but versions.env pins $commit: the upstream tag moved or is not the reviewed one; refusing to build" >&2
    exit 1
  fi
  echo "clone_pinned: $name $tag at $commit (pinned)" >&2
}
