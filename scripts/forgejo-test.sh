#!/usr/bin/env bash
# forgejo-test.sh [go test args...]
#
# The phone's https-only git path against a real Forgejo (rc1 "Forgejo CI
# test (other git hosts)"; covers Codeberg and Gitea): starts a throwaway
# Forgejo container serving HTTPS with a self-signed CA made here, creates
# through its admin CLI a test user, through the API three private repos and
# two access tokens limited to the test repos (write:repository and
# read:repository), runs pkg/mobile's TestForgejo* against it, removes
# everything again and prints the results.
#
#   scripts/forgejo-test.sh            # go test -count=1 -run '^TestForgejo' ./pkg/mobile/
#   scripts/forgejo-test.sh -v         # extra go test args
#
# Trust: the CA exists only in a temp dir of this run. The Go test trusts it
# (and only it) through PQVOLT_TEST_CA_FILE, read by a _test.go file of
# pkg/mobile (never compiled into the apps or the CLI). The host name
# forgejo.test (reserved TLD, never resolvable) is mapped to the container's
# port by the test's own dialer (PQVOLT_FORGEJO_TEST_ADDR), so nothing on the
# machine (hosts file, system trust store) changes.
#
# Environment overrides:
#   DOCKER   docker binary (default: docker on PATH)
#   GO       go binary (default: go on PATH)
#
# Docker: one container named pqvolt-forgejo-test-<pid>, no network or volume
# of its own (default bridge, anonymous volume removed with the container),
# published on 127.0.0.1 at a port Docker picks (always free). Nothing else on
# the Docker host is touched; the container is removed by name on exit and on
# interrupt.
set -euo pipefail

# Forgejo 17.0.3 (stable, 2026-12-10), rootless image, pinned by the digest of
# its multi-arch index (linux/amd64 + linux/arm64 under one digest).
IMAGE=codeberg.org/forgejo/forgejo:17.0.3-rootless@sha256:e35dcbe7539384afe5e90c42bb2a59c03763cfd971c0e4c46691638fc9415bcd
HOST=forgejo.test
USER_NAME=pqtest
REPO_NAME=vault

DOCKER=${DOCKER:-docker}
GO=${GO:-go}
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
NAME=pqvolt-forgejo-test-$$
WORK=$(mktemp -d "${TMPDIR:-/tmp}/pqvolt-forgejo.XXXXXX")
started=0

# shellcheck disable=SC2329 # called by the EXIT trap
cleanup() {
	if [ "$started" = 1 ]; then
		"$DOCKER" rm -f -v "$NAME" >/dev/null 2>&1 || true
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

say() { printf 'forgejo-test: %s\n' "$*" >&2; }
die() {
	say "FAIL: $*"
	if [ "$started" = 1 ]; then
		"$DOCKER" logs --tail 40 "$NAME" >&2 2>&1 || true
	fi
	exit 1
}

command -v "$DOCKER" >/dev/null 2>&1 || die "docker not found"
command -v openssl >/dev/null 2>&1 || die "openssl not found"
command -v curl >/dev/null 2>&1 || die "curl not found"

t0=$(date +%s)

# --- test CA and server certificate (ECDSA P-256, 1 day) --------------------
tls=$WORK/tls
mkdir -p "$tls"
openssl ecparam -name prime256v1 -genkey -noout -out "$tls/ca.key" 2>/dev/null
openssl req -x509 -new -key "$tls/ca.key" -sha256 -days 1 -subj "/CN=pqvolt forgejo test CA" \
	-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
	-out "$tls/ca.crt" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$tls/server.key" 2>/dev/null
openssl req -new -key "$tls/server.key" -subj "/CN=$HOST" -out "$WORK/server.csr" 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$HOST" >"$WORK/server.ext"
openssl x509 -req -in "$WORK/server.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" -CAcreateserial \
	-days 1 -sha256 -extfile "$WORK/server.ext" -out "$tls/server.crt" 2>/dev/null
rm -f "$tls/ca.key" # nothing else is ever signed with it
chmod 0644 "$tls/server.key" "$tls/server.crt" # read by the container's uid 1000 (test-only key)

# --- Forgejo -----------------------------------------------------------------
"$DOCKER" create --name "$NAME" -p 127.0.0.1::3000 \
	-e FORGEJO__security__INSTALL_LOCK=true \
	-e FORGEJO__database__DB_TYPE=sqlite3 \
	-e FORGEJO__server__PROTOCOL=https \
	-e FORGEJO__server__HTTP_PORT=3000 \
	-e FORGEJO__server__DOMAIN="$HOST" \
	-e FORGEJO__server__ROOT_URL="https://$HOST/" \
	-e FORGEJO__server__CERT_FILE=/var/lib/gitea/tls/server.crt \
	-e FORGEJO__server__KEY_FILE=/var/lib/gitea/tls/server.key \
	-e FORGEJO__server__DISABLE_SSH=true \
	-e FORGEJO__service__DISABLE_REGISTRATION=true \
	-e FORGEJO__repository__DEFAULT_PRIVATE=private \
	-e FORGEJO__log__LEVEL=Warn \
	"$IMAGE" >/dev/null || die "docker create"
started=1
"$DOCKER" cp "$tls" "$NAME:/var/lib/gitea/tls" >/dev/null || die "docker cp"
"$DOCKER" start "$NAME" >/dev/null || die "docker start"
port=$("$DOCKER" port "$NAME" 3000/tcp | sed -n 's/^127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p' | head -n 1)
[ -n "$port" ] || die "no published port"
addr=127.0.0.1:$port
base=https://$HOST:$port

api() { # api METHOD PATH [curl args...]: the Forgejo API, trusting only the test CA
	m=$1 p=$2
	shift 2
	curl -fsS --max-time 20 --cacert "$tls/ca.crt" --resolve "$HOST:$port:127.0.0.1" -X "$m" "$base/api/v1$p" "$@"
}

ready=0
for _ in $(seq 1 120); do
	if curl -fsS --max-time 2 --cacert "$tls/ca.crt" --resolve "$HOST:$port:127.0.0.1" "$base/api/healthz" >/dev/null 2>&1; then
		ready=1
		break
	fi
	if [ "$("$DOCKER" inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" != true ]; then
		die "Forgejo exited"
	fi
	sleep 0.5
done
[ "$ready" = 1 ] || die "Forgejo not ready after 60 s"
say "Forgejo up on $addr (https, test CA) after $(($(date +%s) - t0)) s"

fj() { "$DOCKER" exec "$NAME" forgejo "$@"; }
pass=$(openssl rand -hex 16)
fj admin user create --username "$USER_NAME" --password "$pass" --email "$USER_NAME@example.com" \
	--must-change-password=false >/dev/null || die "admin user create"
# The admin CLI has no repo command and its tokens cannot be limited to a
# repo: repos and tokens come from the API (the user's password, never a
# test token). vault and empty: no commit at all (the test seeds vault's
# first commit after checking the refusal; empty stays empty); other: a repo
# the tokens are not limited to.
mkrepo() {
	api POST /user/repos -u "$USER_NAME:$pass" -H 'Content-Type: application/json' \
		-d "{\"name\":\"$1\",\"private\":true,\"auto_init\":$2}" >/dev/null || die "create repo $1"
}
mkrepo "$REPO_NAME" false
mkrepo empty false
mkrepo other true
mktoken() { # mktoken NAME SCOPE REPO...: a token limited to SCOPE on exactly REPO...
	n=$1 sc=$2
	shift 2
	repos=
	for r in "$@"; do repos="$repos${repos:+,}{\"owner\":\"$USER_NAME\",\"name\":\"$r\"}"; done
	api POST "/users/$USER_NAME/tokens" -u "$USER_NAME:$pass" -H 'Content-Type: application/json' \
		-d "{\"name\":\"$n\",\"scopes\":[\"$sc\"],\"repositories\":[$repos]}" |
		sed -n 's/.*"sha1":"\([0-9a-f]*\)".*/\1/p'
}
rw=$(mktoken pqvolt-rw write:repository "$REPO_NAME" empty)
ro=$(mktoken pqvolt-ro read:repository "$REPO_NAME")
[ -n "$rw" ] && [ -n "$ro" ] || die "token creation"
say "user $USER_NAME; private repos $REPO_NAME and empty (no commits), other; tokens write:repository ($REPO_NAME, empty) and read:repository ($REPO_NAME)"

# --- the Go test ---------------------------------------------------------------
say "go test -run '^TestForgejo' ./pkg/mobile/ $*"
set +e
(
	cd "$ROOT"
	PQVOLT_FORGEJO_TEST_URL="https://$HOST/$USER_NAME/$REPO_NAME.git" \
		PQVOLT_FORGEJO_TEST_EMPTY_URL="https://$HOST/$USER_NAME/empty.git" \
		PQVOLT_FORGEJO_TEST_OTHER_URL="https://$HOST/$USER_NAME/other.git" \
		PQVOLT_FORGEJO_TEST_ADDR="$addr" \
		PQVOLT_FORGEJO_TEST_TOKEN="$rw" \
		PQVOLT_FORGEJO_TEST_RO_TOKEN="$ro" \
		PQVOLT_TEST_CA_FILE="$tls/ca.crt" \
		"$GO" test -count=1 -run '^TestForgejo' "$@" ./pkg/mobile/
)
rc=$?
set -e
if [ "$rc" = 0 ]; then
	say "PASS in $(($(date +%s) - t0)) s (Forgejo 17.0.3, $(uname -m))"
else
	say "FAIL (go test exit $rc) after $(($(date +%s) - t0)) s"
fi
exit "$rc"
