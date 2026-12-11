#!/usr/bin/env bash
# Fixture test for .github/scripts/release-json.sh: a fixed SHA256SUMS gives
# the golden release.json (testdata/release-json/release.json, which the Go
# self-update tests in internal/selfupdate parse too), the output is
# deterministic, the channel follows the release tag, and bad input is
# refused. Also checks that release.yml runs the script in both the attest
# and the github-release job and attests release.json.
# Run: .github/scripts/test-release-json.sh (also under /bin/bash 3.2).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
script="$here/release-json.sh"
golden="$here/testdata/release-json/release.json"
sums="$here/testdata/release-json/SHA256SUMS"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }

# up DIR: an upload dir holding the fixture SHA256SUMS and its files (each
# holding its own name, so its size is the name's length)
up() {
  mkdir -p "$1"
  cp "$sums" "$1/SHA256SUMS"
  local n
  for n in $(awk '{print $2}' "$sums"); do printf '%s' "$n" >"$1/$n"; done
}

commit=5b1e9b1c0ffee0000000000000000000000000aa
gen() { "$BASH" "$script" "$@"; } # DIR RELEASE BASE BUILD COMMIT
up "$tmp/a"
gen "$tmp/a" v1.0.25.3-rc1 1.0.25.3 1234 "$commit"
check "rc1 gives the golden release.json" cmp -s "$golden" "$tmp/a/release.json"
if ! cmp -s "$golden" "$tmp/a/release.json"; then diff -u "$golden" "$tmp/a/release.json" || true; fi
up "$tmp/b"
gen "$tmp/b" v1.0.25.3-rc1 1.0.25.3 1234 "$commit"
check "two runs are byte-identical (attest and github-release agree)" cmp -s "$tmp/a/release.json" "$tmp/b/release.json"
check "SHA256SUMS is left alone" cmp -s "$sums" "$tmp/a/SHA256SUMS"

if command -v jq >/dev/null 2>&1; then
  check "output is valid JSON" jq -e . "$tmp/a/release.json" >/dev/null
  n=$(jq '.assets | length' "$tmp/a/release.json")
  check "one asset per SHA256SUMS line" test "$n" -eq "$(wc -l <"$sums" | tr -d ' ')"
fi

field() { # FILE KEY: value of a top-level "key": "value" line
  sed -n "s/^  \"$2\": \"\\(.*\\)\",\{0,1\}\$/\\1/p" "$1"
}
chan_of() { # RELEASE BASE -> channel
  local d="$tmp/c$RANDOM$RANDOM"
  up "$d"
  gen "$d" "$1" "$2" 7 "$commit" >/dev/null
  field "$d/release.json" channel
}
check "-p11 is stable" test "$(chan_of v1.0.25.2-p11 1.0.25.2)" = stable
check "no suffix is stable" test "$(chan_of v1.0.26.1 1.0.26.1)" = stable
check "-rc2 is rc" test "$(chan_of v1.0.25.3-rc2 1.0.25.3)" = rc
check "dev is dev (any base)" test "$(chan_of dev 1.0.25.3)" = dev
d="$tmp/dev"; up "$d"; gen "$d" dev 1.0.25.3 7 "$commit"
check "build is a JSON number" grep -q '^  "build": 7,$' "$d/release.json"

refused() { # DESC DIR ARGS...: the script must exit non-zero
  local desc=$1; shift
  if "$BASH" "$script" "$@" >/dev/null 2>&1; then bad "$desc"; else ok "$desc"; fi
}
up "$tmp/e1"; refused "unknown suffix is refused" "$tmp/e1" v1.0.25.3-beta1 1.0.25.3 7 "$commit"
up "$tmp/e2"; refused "a tag without v is refused" "$tmp/e2" 1.0.25.3 1.0.25.3 7 "$commit"
up "$tmp/e3"; refused "a short commit is refused" "$tmp/e3" v1.0.25.3-rc1 1.0.25.3 7 5b1e9b1
up "$tmp/e3b"; refused "a bad commit is refused" "$tmp/e3b" v1.0.25.3-rc1 1.0.25.3 7 'abc"x'
up "$tmp/e3c"; refused "a tag of another base is refused" "$tmp/e3c" v1.0.25.4-rc1 1.0.25.3 7 "$commit"
up "$tmp/e3d"; refused "build 0 is refused" "$tmp/e3d" v1.0.25.3-rc1 1.0.25.3 0 "$commit"
up "$tmp/e3e"; refused "a non-numeric build is refused" "$tmp/e3e" v1.0.25.3-rc1 1.0.25.3 12a "$commit"
up "$tmp/e3f"; refused "a bad base is refused" "$tmp/e3f" dev 'v1.0' 7 "$commit"
mkdir -p "$tmp/e4"; refused "a missing SHA256SUMS is refused" "$tmp/e4" v1.0.25.3-rc1 1.0.25.3 7 "$commit"
mkdir -p "$tmp/e5"; printf '%s  %s\n' "$(printf 'a%.0s' $(seq 64))" 'bad"name' >"$tmp/e5/SHA256SUMS"
refused "a file name with a quote is refused" "$tmp/e5" v1.0.25.3-rc1 1.0.25.3 7 "$commit"
mkdir -p "$tmp/e6"; printf '%s  %s\n' deadbeef pqvolt-linux-amd64 >"$tmp/e6/SHA256SUMS"
refused "a short digest is refused" "$tmp/e6" v1.0.25.3-rc1 1.0.25.3 7 "$commit"
mkdir -p "$tmp/e7"; printf '%s *%s\n' "$(printf 'a%.0s' $(seq 64))" pqvolt-linux-amd64 >"$tmp/e7/SHA256SUMS"
refused "a binary-mode (*name) line is refused" "$tmp/e7" v1.0.25.3-rc1 1.0.25.3 7 "$commit"
up "$tmp/e8"; echo x >"$tmp/e8/release.json"; refused "an existing release.json is refused" "$tmp/e8" v1.0.25.3-rc1 1.0.25.3 7 "$commit"
up "$tmp/e9"; rm "$tmp/e9/install.sh"; refused "a listed file missing from the dir is refused" "$tmp/e9" v1.0.25.3-rc1 1.0.25.3 7 "$commit"
up "$tmp/e10"; : >"$tmp/e10/install.sh"; refused "an empty file is refused" "$tmp/e10" v1.0.25.3-rc1 1.0.25.3 7 "$commit"
rc=0; "$BASH" "$script" "$tmp/a" v1.0.25.3-rc1 >/dev/null 2>&1 || rc=$?
check "usage error exits 2" test "$rc" -eq 2

# release.yml wiring: both jobs build release.json the same way, attest
# attests it, github-release refuses a release.json that is not the attested one.
wf="$root/.github/workflows/release.yml"
job_body() { # JOB: the lines of that job
  awk -v job="$1" '/^  [A-Za-z0-9_-]+:$/ { injob = ($1 == job ":") } injob' "$wf"
}
check "attest runs release-json.sh" grep -q 'release-json.sh ./upload' <<<"$(job_body attest)"
check "github-release runs release-json.sh" grep -q 'release-json.sh ./upload' <<<"$(job_body github-release)"
check "attest attests release.json / release-unsigned.json" grep -q 'subject-path: upload/release\*.json' <<<"$(job_body attest)"
check "tags publish release-unsigned.json (the signer makes release.json)" grep -q 'mv upload/release.json upload/release-unsigned.json' <<<"$(job_body github-release)"
check "github-release compares release.json with the attested digest" grep -q 'ATTESTED_RELEASE_JSON' <<<"$(job_body github-release)"
check "attest outputs the release.json digest" grep -q 'release_json_sha256:' <<<"$(job_body attest)"

echo "release-json tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
