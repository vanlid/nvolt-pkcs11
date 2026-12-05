#!/usr/bin/env bash
# smoke-artifact.sh [options] BINARY
#
# Smoke test of one shipped pqvolt binary on the machine it is built for
# (rc2 item 27 B). release.yml runs it, through scripts/smoke-release.sh, on
# each artifact's native runner before github-release may publish; it works
# the same on a laptop. bash on Linux and macOS, Git Bash on Windows (the
# default `shell: bash` of the hosted Windows runners).
#
# Steps (each a separate process, stdin closed, a timeout each):
#   1. `BINARY version` and `BINARY --version` run; with --version V the
#      latter must print exactly "pqvolt V".
#   2. Module load (--load MODE): load the TPM PKCS#11 module the binary uses
#      and accept only a clean outcome:
#        - "no TPM": the module loaded and C_Initialize failed cleanly
#          (output names "C_Initialize: CKR_<code>", as an error with exit 1
#          or, for the built-in module, a "Could not list this module:" line
#          with exit 0), or
#        - "TPM": the module listed its wolfPKCS11 token (exit 0).
#      A crash (Go panic, signal, Windows exception), a load error (dlopen /
#      LoadLibrary, missing C_GetFunctionList) or a hang fails. Modes:
#        embedded       `pkcs11 list --pkcs11-module embedded` (pkcs11 +
#                       tpm_embed builds: linux/windows pqvolt-<os>-<arch>)
#        auto           `pkcs11 list` (tpm-static: module linked in)
#        module:<path>  `pkcs11 list --pkcs11-module <path>` (a standalone
#                       wolfpkcs11-tpm-* module, loaded by BINARY)
#        no-embedded    darwin: must say it has no embedded module
#        stub           no-pkcs11 build: must say it has no PKCS#11 support
#        skip           no load step
#   3. Software round trip (unless --no-roundtrip) in a throwaway home and a
#      throwaway local vault (temp dirs; no git remote, no network, nothing
#      outside the temp dir): machine init -> init -> push -> pull -> run,
#      then the hybrid round trip: machine upgrade --sealer software (the
#      wrap must become hybrid-v1) -> push -> pull -> run.
#   4. TPM round trip (with --tpm MODULE, for a runner that HAS a TPM, or
#      swtpm in CI; with --tpm-if-present MODULE only when step 2 found a
#      TPM, else one "SMOKE-TPM: skipped" line): pkcs11 generate (default key type) on the wolfPKCS11
#      token -> machine init --pkcs11 -> init -> push -> pull -> machine
#      upgrade --sealer tpm -> push -> pull. Token store: a fresh temp dir
#      (WOLFPKCS11_TOKEN_PATH), never a real store; PIN from NVOLT_PKCS11_PIN
#      (default 1234).
#
# Every NVOLT_* / PQVOLT_* / WOLFPKCS11_* variable of the caller is dropped
# first, so a real home or token store is never touched. Prints one
# "SMOKE-LOAD: <outcome>" line and ends with "SMOKE: PASS <binary>"; exit 0
# on pass, 1 on a failed step, 2 on usage errors.
#
#   scripts/smoke-artifact.sh --version v1.0.25.2-rc2 --load embedded ./pqvolt-linux-amd64
#   scripts/smoke-artifact.sh --load module:./wolfpkcs11-tpm-linux-amd64.so --no-roundtrip ./pqvolt-linux-amd64
set -uo pipefail

usage() {
	echo "usage: $0 [--version V] [--load embedded|auto|module:<path>|no-embedded|stub|skip] [--no-roundtrip] [--tpm|--tpm-if-present MODULE] [--timeout SEC] BINARY" >&2
	exit 2
}

want_version=
load=skip
roundtrip=1
tpm_module=
tpm_if_present=0
step_timeout=${SMOKE_TIMEOUT:-120}
while [ "$#" -gt 0 ]; do
	case "$1" in
	--version) [ "$#" -ge 2 ] || usage; want_version=$2; shift 2 ;;
	--load) [ "$#" -ge 2 ] || usage; load=$2; shift 2 ;;
	--no-roundtrip) roundtrip=0; shift ;;
	--tpm) [ "$#" -ge 2 ] || usage; tpm_module=$2; shift 2 ;;
	--tpm-if-present) [ "$#" -ge 2 ] || usage; tpm_module=$2; tpm_if_present=1; shift 2 ;;
	--timeout) [ "$#" -ge 2 ] || usage; step_timeout=$2; shift 2 ;;
	--) shift; break ;;
	-*) usage ;;
	*) break ;;
	esac
done
[ "$#" -eq 1 ] || usage
bin=$1
[ -f "$bin" ] || { echo "smoke: $bin: no such file" >&2; exit 2; }
case "$load" in
embedded | auto | no-embedded | stub | skip) ;;
module:?*) [ -f "${load#module:}" ] || { echo "smoke: ${load#module:}: no such file" >&2; exit 2; } ;;
*) usage ;;
esac

# Native path for an argument or variable handed to the binary: on Windows
# (Git Bash) a /tmp/... path means nothing to a native exe.
native() {
	if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}
abspath() { (cd "$(dirname "$1")" && printf '%s/%s\n' "$(pwd -P)" "$(basename "$1")"); }

# Drop every pqvolt/nvolt/wolfPKCS11 variable of the caller (keep the PIN
# for --tpm, read before the purge).
pin=${NVOLT_PKCS11_PIN:-${PQVOLT_PKCS11_PIN:-1234}}
while IFS= read -r v; do unset "${v%=}"; done < <(env | grep -Eo '^(NVOLT|PQVOLT|WOLFPKCS11)_[A-Za-z0-9_]*=' || true)

# The wolfPKCS11 2.2 module caps its token store path at 64 bytes, and the
# built-in module refuses a longer one, so the whole work tree must stay short:
# on Windows (Git Bash) the default temp dir (C:\Users\RUNNER~1\AppData\Local\
# Temp\...) is already ~50 bytes, so use a short root (C:\pqs.XXXXXX, ~14 bytes)
# there, falling back to the temp dir if it is not writable.
work=
if command -v cygpath >/dev/null 2>&1; then
	work=$(mktemp -d "$(cygpath -u "${SystemDrive:-C:}/")pqs.XXXXXX" 2>/dev/null) || work=
fi
[ -n "$work" ] || work=$(mktemp -d "${TMPDIR:-/tmp}/pqsmoke.XXXXXX")
cleanup() { rm -rf "$work"; }
trap cleanup EXIT

# Run the binary from a copy (downloaded artifacts lose the exec bit).
exe=$work/bin/$(basename "$bin")
mkdir -p "$work/bin" "$work/home" "$work/project"
cp "$bin" "$exe"
chmod +x "$exe"

export NO_COLOR=1
export HOME="$work/home"
export NVOLT_CONFIG
NVOLT_CONFIG=$(native "$work/home/.nvolt")
if command -v cygpath >/dev/null 2>&1; then
	USERPROFILE=$(native "$work/home")
	export USERPROFILE
fi
# The vault is a plain local directory: no git above it.
export GIT_CEILING_DIRECTORIES="$work"

fail() {
	echo "SMOKE: FAIL $(basename "$bin"): $*" >&2
	exit 1
}

# crashed OUTFILE: a Go panic/fatal error, a signal, or a Windows exception.
crashed() {
	grep -Eq '^(panic: |fatal error: |SIGSEGV|SIGBUS|SIGILL|unexpected signal|Exception 0x|runtime: )' "$1"
}

# pq ARGS...: run the binary in the throwaway project; output in $work/out,
# exit code in $rc. A step that runs past the timeout is killed (rc 124).
rc=0
pq() {
	local args=("$@")
	echo "\$ $(basename "$bin") ${args[*]}"
	(cd "$work/project" && exec "$exe" "${args[@]}") </dev/null >"$work/out" 2>&1 &
	local pid=$! waited=0
	while kill -0 "$pid" 2>/dev/null; do
		if [ "$waited" -ge $((step_timeout * 10)) ]; then
			kill -9 "$pid" 2>/dev/null
			wait "$pid" 2>/dev/null
			rc=124
			sed 's/^/    /' "$work/out"
			echo "    (killed after ${step_timeout}s)"
			return
		fi
		sleep 0.1
		waited=$((waited + 1))
	done
	wait "$pid"
	rc=$?
	sed 's/^/    /' "$work/out"
	echo "    (exit $rc)"
}

# must ARGS...: pq, and fail unless it exited 0 without a crash.
must() {
	pq "$@"
	if crashed "$work/out"; then fail "'$*' crashed"; fi
	[ "$rc" -eq 0 ] || fail "'$*' exited $rc"
}

has() { grep -Eq -- "$1" < <(tr -d '\r' <"$work/out"); }

# --- 1. version ------------------------------------------------------------
must version
must --version
if [ -n "$want_version" ]; then
	got=$(tr -d '\r' <"$work/out" | head -1)
	[ "$got" = "pqvolt $want_version" ] || fail "--version printed '$got', want 'pqvolt $want_version'"
fi

# --- 2. module load --------------------------------------------------------
load_outcome=n/a
case "$load" in
skip) ;;
no-embedded)
	pq pkcs11 list --pkcs11-module embedded
	crashed "$work/out" && fail "pkcs11 list crashed"
	{ [ "$rc" -eq 1 ] && has 'built without an embedded PKCS#11 module'; } ||
		fail "want the 'built without an embedded PKCS#11 module' error (exit 1), got exit $rc"
	load_outcome=no-embedded-module
	;;
stub)
	pq pkcs11 list
	crashed "$work/out" && fail "pkcs11 list crashed"
	{ [ "$rc" -eq 1 ] && has 'not built with PKCS#11 support'; } ||
		fail "want the 'not built with PKCS#11 support' error (exit 1), got exit $rc"
	load_outcome=stub
	;;
*)
	case "$load" in
	embedded) pq pkcs11 list --pkcs11-module embedded ;;
	auto) pq pkcs11 list ;;
	module:*) pq pkcs11 list --pkcs11-module "$(native "$(abspath "${load#module:}")")" ;;
	esac
	crashed "$work/out" && fail "pkcs11 list crashed (module load)"
	[ "$rc" -eq 124 ] && fail "pkcs11 list hung (module load)"
	if [ "$rc" -le 1 ] && has 'C_Initialize: CKR_[A-Z_]+'; then
		# Loaded (dlopen + C_GetFunctionList worked), no usable TPM here.
		load_outcome="no-TPM ($(tr -d '\r' <"$work/out" | grep -Eo 'C_Initialize: CKR_[A-Z_]+' | head -1))"
	elif [ "$rc" -eq 0 ] && has 'wolfPKCS11' && ! has 'Could not list'; then
		load_outcome=TPM
	else
		fail "module load: neither a clean C_Initialize error nor a listed TPM token (exit $rc)"
	fi
	;;
esac
echo "SMOKE-LOAD: $load_outcome"

# --- 3. software round trip (classical, then hybrid) -------------------------
check_pull() { # KEY=VALUE...
	must pull
	local kv
	for kv in "$@"; do has "^$kv\$" || fail "pull did not return $kv"; done
}
check_run() { # expected "a:b"
	must run -- sh -c 'echo "got:$SMOKE_A:$SMOKE_B"'
	has "^got:$1\$" || fail "run did not see got:$1"
}
wrap_scheme() {
	local f
	f=$(find "$work/project" -path '*wrapped_keys/default/*.json' -type f | head -1)
	[ -n "$f" ] || fail "no wrapped key file in the vault"
	tr -d '\r' <"$f" | sed -n 's/.*"scheme": *"\([^"]*\)".*/\1/p' | head -1
}

if [ "$roundtrip" = 1 ]; then
	must machine init --name smoke
	must init
	must push -k SMOKE_A=one
	check_pull SMOKE_A=one
	check_run "one:"
	must machine upgrade --sealer software
	has 'sealer software' || fail "machine upgrade did not use the software sealer"
	s=$(wrap_scheme)
	[ "$s" = hybrid-v1 ] || fail "wrap scheme after upgrade is '$s', want hybrid-v1"
	must push -k SMOKE_B=two
	check_pull SMOKE_A=one SMOKE_B=two
	check_run "one:two"
	echo "SMOKE-ROUNDTRIP: software classical + hybrid (sealer software) ok"
fi

# --- 4. TPM round trip (runner with a TPM, or swtpm) --------------------------
if [ -n "$tpm_module" ] && [ "$tpm_if_present" = 1 ] && [ "$load_outcome" != TPM ]; then
	echo "SMOKE-TPM: skipped (no TPM: $load_outcome)"
	tpm_module=
fi
if [ -n "$tpm_module" ]; then
	rm -rf "${work:?}/home" "${work:?}/project"
	mkdir -p "$work/home" "$work/project" "$work/tok"
	tok=$(native "$work/tok")
	[ "${#tok}" -le 64 ] || fail "token store path $tok is longer than 64 characters"
	export WOLFPKCS11_TOKEN_PATH="$tok" NVOLT_PKCS11_PIN="$pin"
	mod=$tpm_module
	case "$mod" in embedded | builtin) ;; *) mod=$(native "$(abspath "$mod")") ;; esac
	must pkcs11 list --pkcs11-module "$mod"
	has 'wolfPKCS11' || fail "no wolfPKCS11 token listed"
	must pkcs11 generate --pkcs11-module "$mod" --token wolfPKCS11 --label pqsmoke --id 71 --pkcs11-pin-mode env
	must machine init --pkcs11 --pkcs11-module "$mod" \
		--pkcs11-uri 'pkcs11:token=wolfPKCS11;id=%71;type=private' --pkcs11-pin-mode env
	must init
	must push -k SMOKE_A=tpm
	check_pull SMOKE_A=tpm
	must machine upgrade --sealer tpm
	has 'sealer tpm' || fail "machine upgrade did not use the tpm sealer"
	s=$(wrap_scheme)
	[ "$s" = hybrid-v1 ] || fail "wrap scheme after the tpm upgrade is '$s', want hybrid-v1"
	must push -k SMOKE_B=tpm2
	check_pull SMOKE_A=tpm SMOKE_B=tpm2
	echo "SMOKE-TPM: TPM key + tpm sealer round trip ok"
fi

echo "SMOKE: PASS $(basename "$bin") (load: $load_outcome)"
