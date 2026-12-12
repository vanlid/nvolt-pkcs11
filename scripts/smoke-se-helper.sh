#!/usr/bin/env bash
# smoke-se-helper.sh HELPER
#
# Smoke test of one shipped macOS Secure Enclave helper (pqvolt-se-darwin-
# <arch>, tools/pqvolt-se) on the Mac it is built for (U16, rc1). release.yml
# runs it through scripts/smoke-release.sh on the darwin runners; it works the
# same on a laptop. Steps (stdin closed, a timeout each, run from a copy in a
# temp dir; nothing outside it is touched):
#   1. `HELPER version` prints exactly {"version":"1"} (exit 0).
#   2. `HELPER create --out <temp>/blob` has one of two clean outcomes:
#        - a Secure Enclave: exit 0, a {"public_key_der_b64": ...} line and a
#          non-empty blob file of mode 0600 ("SMOKE-LOAD: secure-enclave"; the
#          blob is deleted: it is the only handle to that key);
#        - none (a VM runner): exit 1 and exactly
#          {"error":"Secure Enclave is not available on this Mac"}
#          ("SMOKE-LOAD: no-secure-enclave").
#      A crash, a signal, other output or a hang fails. A helper that the
#      system refuses to run (a code signature problem) fails here too.
#   3. `HELPER bogus` exits 1 with one {"error": "usage: ..."} line.
# Ends with "SMOKE: PASS <helper>"; exit 0 on pass, 1 on a failed step, 2 on
# usage errors. Bash 3.2 compatible.
set -uo pipefail

[ "$#" -eq 1 ] || { echo "usage: $0 HELPER" >&2; exit 2; }
bin=$1
[ -f "$bin" ] || { echo "smoke: $bin: no such file" >&2; exit 2; }
step_timeout=${SMOKE_TIMEOUT:-60}

work=$(mktemp -d "${TMPDIR:-/tmp}/pqse.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
# Run from a copy (downloaded artifacts lose the exec bit).
exe=$work/pqvolt-se
cp "$bin" "$exe" && chmod +x "$exe" || exit 1

fail() {
	echo "SMOKE: FAIL $(basename "$bin"): $*" >&2
	exit 1
}

# se ARGS...: run the helper; stdout+stderr in $work/out, exit code in $rc.
rc=0
se() {
	echo "\$ pqvolt-se $*"
	(cd "$work" && exec "$exe" "$@") </dev/null >"$work/out" 2>&1 &
	local pid=$! waited=0
	while kill -0 "$pid" 2>/dev/null; do
		if [ "$waited" -ge $((step_timeout * 10)) ]; then
			kill -9 "$pid" 2>/dev/null
			wait "$pid" 2>/dev/null
			rc=124
			sed 's/^/    /' "$work/out"
			return
		fi
		sleep 0.1
		waited=$((waited + 1))
	done
	rc=0
	wait "$pid" || rc=$?
	sed 's/^/    /' "$work/out"
}

se version
[ "$rc" = 0 ] || fail "version exited $rc"
[ "$(cat "$work/out")" = '{"version":"1"}' ] || fail "version printed something other than {\"version\":\"1\"}"

se create --out "$work/blob"
if [ "$rc" = 0 ]; then
	grep -Eq '^\{"public_key_der_b64":"[A-Za-z0-9+/\\=]+"\}$' "$work/out" || fail "create printed no public key"
	[ -s "$work/blob" ] || fail "create wrote no blob"
	mode=$(stat -c %a "$work/blob" 2>/dev/null || stat -f %Lp "$work/blob" 2>/dev/null)
	# Git-bash on Windows has no POSIX modes (the script's tests run there too; the helper itself is macOS only).
	case "$(uname -s)" in
	MINGW* | MSYS* | CYGWIN*) ;;
	*) [ "$mode" = 600 ] || fail "blob mode is $mode, not 600" ;;
	esac
	rm -f "$work/blob"
	echo "SMOKE-LOAD: secure-enclave"
elif [ "$rc" = 1 ] && [ "$(cat "$work/out")" = '{"error":"Secure Enclave is not available on this Mac"}' ]; then
	[ ! -e "$work/blob" ] || fail "create failed but left a blob"
	echo "SMOKE-LOAD: no-secure-enclave"
else
	fail "create: exit $rc, not a clean outcome"
fi

se bogus
[ "$rc" = 1 ] || fail "an unknown command exited $rc, not 1"
grep -Eq '^\{"error":"usage: ' "$work/out" || fail "an unknown command printed no usage error"

echo "SMOKE: PASS $(basename "$bin")"
