#!/usr/bin/env bash
# Builds a TEST image (local pqvolt binary, never the real service) and runs the
# signer test suite inside it, plus two build checks. Run from anywhere on the Mac:
#   deploy/signer/test.sh
# Touches nothing but the image tag pqvolt-signer:test and throwaway containers.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
export PATH=/usr/local/bin:/opt/homebrew/bin:$PATH   # docker/go over non-interactive ssh
IMAGE=pqvolt-signer:test

echo "== build local pqvolt (linux/amd64, static)"
mkdir -p local
(cd ../.. && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags nethttpomithttp2 -o deploy/signer/local/pqvolt ./cmd/pqvolt)

echo "== check: the release build refuses the pqvolt placeholder"
if grep -q '^PQVOLT_SHA256=PLACEHOLDER' versions.env; then
  if out=$(docker build --platform linux/amd64 --target pqvolt-release --progress plain . 2>&1); then
    echo "FAIL: build with the placeholder succeeded"; exit 1
  fi
  if grep -q "still has the pqvolt placeholder" <<<"$out"; then
    echo "  ok   placeholder build fails with a clear message"
  else
    echo "$out" | tail -20; echo "FAIL: unexpected build error"; exit 1
  fi
else
  echo "  skip (versions.env already pinned)"
fi

echo "== build $IMAGE (PQVOLT_SOURCE=local)"
docker build --platform linux/amd64 --build-arg PQVOLT_SOURCE=local -t "$IMAGE" -q . >/dev/null

echo "== smoke: tools in the image"
docker run --rm --platform linux/amd64 --read-only --tmpfs /work:uid=10001,gid=10001,mode=0700 \
  --entrypoint /opt/signer/bin/entrypoint.sh "$IMAGE" bash -c \
  'set -e; id -u; pqvolt version; gh --version | head -1; apksigner --version; java -version 2>&1 | head -1; zipalign 2>&1 | sed -n 1p || true'

echo "== lint: release.yml (actionlint, incl. shellcheck of the run: blocks)"
if command -v actionlint >/dev/null; then
  actionlint ../../.github/workflows/release.yml && echo "  ok   actionlint release.yml"
else
  echo "  skip (actionlint not installed: brew install actionlint)"
fi

echo "== lint: signer scripts and test mocks (shellcheck, warnings and errors)"
if command -v shellcheck >/dev/null; then
  shellcheck -x -S warning bin/*.sh tests/mocks/* tests/run-tests.sh && echo "  ok   shellcheck"
else
  echo "  skip (shellcheck not installed: brew install shellcheck)"
fi

echo "== test suite (read-only root fs, tmpfs work dir, tests + release.yml mounted read-only)"
docker run --rm --platform linux/amd64 --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /work:uid=10001,gid=10001,mode=0700,size=256m \
  --tmpfs /data:uid=10001,gid=10001,mode=0700 \
  -v "$PWD/tests:/opt/signer/tests:ro" \
  -v "$PWD/../../.github/workflows/release.yml:/opt/signer/release.yml:ro" \
  --entrypoint /opt/signer/bin/entrypoint.sh "$IMAGE" /opt/signer/tests/run-tests.sh
