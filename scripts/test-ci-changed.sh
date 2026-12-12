#!/bin/sh
# Fixture test for .github/scripts/ci-changed.sh (rc2 item 27 I): a temp git
# repo with commits; asserts the go/mobile/ci outputs per kind of change.
# Run: scripts/test-ci-changed.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
script="$here/../.github/scripts/ci-changed.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cd "$tmp"
git init -q .
git config user.name t
git config user.email t@example.invalid
git config commit.gpgsign false
mkdir -p cmd pkg/core pkg/mobile mobile/android docs scripts .github/workflows build/pkcs11 internal/cli/testdata
for f in cmd/main.go pkg/core/a.go pkg/mobile/m.go mobile/android/App.kt docs/a.md README.md \
	scripts/x.sh .github/workflows/ci.yml build/pkcs11/build-module.sh go.mod go.sum \
	internal/cli/testdata/g.txt Makefile; do
	echo base >"$f"
done
git add -A && git commit -qm base
base=$(git rev-parse HEAD)

fail=0
# check NAME "files to change" EVENT EXPECT [HEAVY] [REF_TYPE] [BASE_OVERRIDE]
check() {
	name=$1 files=$2 event=$3 expect=$4 heavy=${5:-false} reftype=${6:-branch} baseov=${7:-}
	git checkout -q "$base" 2>/dev/null
	git checkout -q -B t "$base"
	for f in $files; do
		mkdir -p "$(dirname "$f")"
		echo "change $name" >>"$f"
	done
	git add -A && git commit -qm "$name" --allow-empty
	b=${baseov:-$base}
	[ "$b" != EMPTY ] || b=
	got=$(EVENT=$event REF_TYPE=$reftype HEAVY=$heavy BASE=$b BEFORE=$b GITHUB_OUTPUT= sh "$script" | tr '\n' ' ')
	if [ "$got" = "$expect " ]; then echo "ok   $name"; else echo "FAIL $name: got '$got' want '$expect'"; fail=1; fi
}

T="go=true mobile=true ci=true"
check go-only "cmd/main.go" pull_request "go=true mobile=false ci=false"
check go-mod "go.mod" pull_request "go=true mobile=true ci=false"
check wolf-build "build/pkcs11/build-module.sh" push "go=true mobile=false ci=false"
check testdata "internal/cli/testdata/g.txt" pull_request "go=true mobile=false ci=false"
check mobile-only "mobile/android/App.kt" pull_request "go=false mobile=true ci=false"
check mobile-deps "pkg/core/a.go" pull_request "go=true mobile=true ci=false"
check pkg-mobile "pkg/mobile/m.go" push "go=true mobile=true ci=false"
check docs-only "docs/a.md README.md" pull_request "go=false mobile=false ci=false"
check unknown-file "Makefile" pull_request "go=true mobile=false ci=false"
check workflow "$(printf '.github/workflows/ci.yml')" pull_request "$T"
check script "scripts/x.sh" push "$T"
check ios-script "scripts/ios-build.sh" pull_request "$T"
check unknown-range "cmd/main.go" pull_request "$T" false branch EMPTY
check unknown-range-zero "mobile/android/App.kt" push "$T" false branch 0000000000000000000000000000000000000000
check bad-range "cmd/main.go" pull_request "$T" false branch deadbeefdeadbeefdeadbeefdeadbeefdeadbeef
check dispatch "docs/a.md" workflow_dispatch "$T"
check tag "docs/a.md" push "$T" true tag
check ready-pr "docs/a.md" pull_request "$T" true

# pull_request synchronize: only the pushed range (BEFORE..AFTER) counts, not the
# whole PR. PR = base -> code commit (cmd/main.go) -> pushed docs commit.
sync() {
	name=$1 before=$2 after=$3 expect=$4
	got=$(EVENT=pull_request ACTION=synchronize REF_TYPE=branch HEAVY=false BASE=$base BEFORE=$before AFTER=$after GITHUB_OUTPUT= sh "$script" | tr '\n' ' ')
	if [ "$got" = "$expect " ]; then echo "ok   $name"; else echo "FAIL $name: got '$got' want '$expect'"; fail=1; fi
}
git checkout -q -B pr "$base"
echo code >>cmd/main.go && git add -A && git commit -qm code && code=$(git rev-parse HEAD)
echo doc >>docs/a.md && git add -A && git commit -qm doc && doc=$(git rev-parse HEAD)
sync sync-docs-on-code-pr "$code" "$doc" "go=false mobile=false ci=false"
sync sync-code-push "$base" "$code" "go=true mobile=false ci=false"
sync sync-forced-gone deadbeefdeadbeefdeadbeefdeadbeefdeadbeef "$doc" "$T"
sync sync-zero-before 0000000000000000000000000000000000000000 "$doc" "go=true mobile=false ci=false"
# HEAD is GitHub's merge commit: a base-branch change in it must not count.
echo merged >>mobile/android/App.kt && git add -A && git commit -qm fake-merge
sync sync-ignores-merge-head "$code" "$doc" "go=false mobile=false ci=false"
# opened/reopened (no ACTION=synchronize) keep the whole PR diff.
got=$(EVENT=pull_request ACTION=opened HEAVY=false BASE=$base BEFORE=$code AFTER=$doc GITHUB_OUTPUT= sh "$script" | tr '\n' ' ')
if [ "$got" = "go=true mobile=true ci=false " ]; then echo "ok   opened-whole-pr"; else echo "FAIL opened-whole-pr: got '$got'"; fail=1; fi

# GITHUB_OUTPUT is appended to when set.
git checkout -q -B t "$base"
echo x >>cmd/main.go && git add -A && git commit -qm out
EVENT=pull_request BASE=$base HEAVY=false GITHUB_OUTPUT="$tmp/out" sh "$script" >/dev/null
if [ "$(tr '\n' ' ' <"$tmp/out")" = "go=true mobile=false ci=false " ]; then echo "ok   github-output"; else echo "FAIL github-output"; fail=1; fi

# .github/scripts/ci-only.sh (the `only` dispatch input): checkonly NAME "ENV..." EXPECTED-SUBSTRING
only="$here/../.github/scripts/ci-only.sh"
checkonly() {
	name=$1 envs=$2 want=$3
	# shellcheck disable=SC2086
	got=$(env -i PATH="$PATH" $envs sh "$only" 2>&1 | tr '\n' ' ')
	case "$got" in
	*"$want"*) echo "ok   only-$name" ;;
	*) echo "FAIL only-$name: got '$got' want '*$want*'"; fail=1 ;;
	esac
}
NOGO="run_checks=false run_unit=false run_softhsm=false run_build_tags=false run_native=false run_swtpm=false run_tpm2=false run_probe=false"
NOMOB="run_android=false run_ios=false run_emulator=false run_ios_ui=false"
ALLON='run_checks=true run_unit=true run_softhsm=true run_build_tags=true run_native=true run_swtpm=true run_tpm2=true run_probe=true run_android=true run_ios=true run_emulator=true run_ios_ui=true test_variants=["software","pkcs11"] native_os=["windows-latest","windows-11-arm","ubuntu-24.04-arm","macos-latest"] probe_os=["windows-latest","windows-11-arm"] swtpm_runners=["ubuntu-latest","ubuntu-24.04-arm"]'
D="EVENT=workflow_dispatch GO=true MOBILE=true HEAVY=true"
checkonly dispatch-default "$D" "$ALLON"
checkonly dispatch-all "$D ONLY=all" "$ALLON"
checkonly all-in-list "$D ONLY=fast,all" "$ALLON"
checkonly pr-ready "EVENT=pull_request GO=true MOBILE=true HEAVY=true ONLY=fast" "$ALLON"
checkonly pr-light-ignores-only "EVENT=pull_request GO=true MOBILE=false HEAVY=false ONLY=android" "run_checks=true run_unit=true run_softhsm=true run_build_tags=true run_native=false run_swtpm=true run_tpm2=true run_probe=false run_android=false run_ios=false run_emulator=false run_ios_ui=false test_variants=[\"software\",\"pkcs11\"]"
checkonly pr-light-swtpm "EVENT=pull_request GO=true MOBILE=false HEAVY=false" 'swtpm_runners=["ubuntu-latest"]'
checkonly fast "$D ONLY=fast" "run_checks=true run_unit=true run_softhsm=true run_build_tags=false run_native=false run_swtpm=false run_tpm2=false run_probe=false $NOMOB"
checkonly fast-build-tags "$D ONLY=fast,build-tags" "run_checks=true run_unit=true run_softhsm=true run_build_tags=true run_native=false"
checkonly native-windows "$D ONLY=native-windows" 'run_native=true run_swtpm=false run_tpm2=false run_probe=false run_android=false run_ios=false run_emulator=false run_ios_ui=false test_variants=["software"] native_os=["windows-latest","windows-11-arm"]'
checkonly native-macos "$D ONLY=native-macos" 'native_os=["macos-latest"]'
checkonly native-linux-arm "$D ONLY=native-linux-arm" 'native_os=["ubuntu-24.04-arm"]'
checkonly native "$D ONLY=native" 'run_native=true run_swtpm=false run_tpm2=false run_probe=false run_android=false run_ios=false run_emulator=false run_ios_ui=false test_variants=["software"] native_os=["windows-latest","windows-11-arm","ubuntu-24.04-arm","macos-latest"]'
checkonly native-mix "$D ONLY=native-macos,native-windows" 'native_os=["windows-latest","windows-11-arm","macos-latest"]'
checkonly tpm-probe-only "$D ONLY=tpm-probe" "run_checks=false run_unit=false run_softhsm=false run_build_tags=false run_native=false run_swtpm=false run_tpm2=false run_probe=true run_android=false"
checkonly swtpm "$D ONLY=swtpm" "run_swtpm=true run_tpm2=false"
checkonly tpm2 "$D ONLY=tpm2" "run_swtpm=false run_tpm2=true"
checkonly android "$D ONLY=android" "run_android=true run_ios=false run_emulator=false run_ios_ui=false"
checkonly android-emulator "$D ONLY=android-emulator" "run_android=false run_ios=false run_emulator=true run_ios_ui=false"
checkonly ios "$D ONLY=ios" "run_android=false run_ios=true run_emulator=false run_ios_ui=false"
checkonly ios-ui "$D ONLY=ios-ui" "run_android=false run_ios=false run_emulator=false run_ios_ui=true"
checkonly go "$D ONLY=go" "run_checks=true run_unit=true run_softhsm=true run_build_tags=true run_native=true run_swtpm=true run_tpm2=true run_probe=true $NOMOB"
checkonly mobile "$D ONLY=mobile" "$NOGO run_android=true run_ios=true run_emulator=true run_ios_ui=true"
checkonly checks "$D ONLY=checks" "run_checks=true run_unit=false run_softhsm=false run_build_tags=false"
checkonly unit "$D ONLY=unit" 'run_checks=false run_unit=true run_softhsm=false run_build_tags=false run_native=false run_swtpm=false run_tpm2=false run_probe=false run_android=false run_ios=false run_emulator=false run_ios_ui=false test_variants=["software"]'
checkonly softhsm "$D ONLY=softhsm" 'run_checks=false run_unit=false run_softhsm=true run_build_tags=false run_native=false run_swtpm=false run_tpm2=false run_probe=false run_android=false run_ios=false run_emulator=false run_ios_ui=false test_variants=["pkcs11"]'
checkonly unit-softhsm "$D ONLY=unit,softhsm" 'run_checks=false run_unit=true run_softhsm=true run_build_tags=false'
checkonly unit-softhsm-variants "$D ONLY=unit,softhsm" 'test_variants=["software","pkcs11"] native_os'
checkonly mobile-variants "$D ONLY=mobile" 'test_variants=["software"]'
# forgejo (pkg/mobile against a Forgejo container): with the mobile jobs, its own group, in the mobile family.
checkonly forgejo-pr-mobile "EVENT=pull_request GO=false MOBILE=true HEAVY=false" "run_forgejo=true"
checkonly forgejo-pr-go-only "EVENT=pull_request GO=true MOBILE=false HEAVY=true" "run_forgejo=false"
checkonly forgejo-dispatch-all "$D" "run_forgejo=true"
checkonly forgejo-only "$D ONLY=forgejo" "$NOGO run_android=false run_ios=false run_emulator=false run_ios_ui=false test_variants=[\"software\"]"
checkonly forgejo-only-runs "$D ONLY=forgejo" "run_forgejo=true"
checkonly forgejo-mobile "$D ONLY=mobile" "run_forgejo=true"
checkonly forgejo-not-go "$D ONLY=go" "run_forgejo=false"
checkonly forgejo-not-android "$D ONLY=android" "run_forgejo=false"
# gitlab (pkg/mobile against gitlab.com): same gating as forgejo, its own group.
checkonly gitlab-pr-mobile "EVENT=pull_request GO=false MOBILE=true HEAVY=false" "run_forgejo=true run_gitlab=true"
checkonly gitlab-pr-go-only "EVENT=pull_request GO=true MOBILE=false HEAVY=true" "run_forgejo=false run_gitlab=false"
checkonly gitlab-push-docs "EVENT=push GO=false MOBILE=false HEAVY=false" "run_gitlab=false"
checkonly gitlab-tag "EVENT=push GO=true MOBILE=true HEAVY=true" "run_gitlab=true"
checkonly gitlab-dispatch-all "$D" "run_forgejo=true run_gitlab=true"
checkonly gitlab-only "$D ONLY=gitlab" "$NOGO run_android=false run_ios=false run_emulator=false run_ios_ui=false"
checkonly gitlab-only-runs "$D ONLY=gitlab" "run_forgejo=false run_gitlab=true"
checkonly forgejo-only-not-gitlab "$D ONLY=forgejo" "run_forgejo=true run_gitlab=false"
checkonly gitlab-mobile "$D ONLY=mobile" "run_forgejo=true run_gitlab=true"
checkonly gitlab-not-go "$D ONLY=go" "run_gitlab=false"
# PC runner labels (vanlid/github-runners pc/): NOW fixed, PC_RUNNER_SEEN relative to it.
P="EVENT=pull_request GO=true MOBILE=true HEAVY=true NOW=1000000 REPO=pqvolt/pqvolt"
PCON="PC_RUNNER=on PC_RUNNER_SEEN=999700 PC_RUNNER_OS=linux,windows"
checkonly pc-off "$P" 'native_os=["windows-latest","windows-11-arm","ubuntu-24.04-arm","macos-latest"] probe_os=["windows-latest","windows-11-arm"] swtpm_runners=["ubuntu-latest","ubuntu-24.04-arm"] linux_runner=ubuntu-latest'
checkonly pc-on "$P $PCON HEAD_REPO=pqvolt/pqvolt" 'native_os=["vanlid-pc-windows","windows-11-arm","ubuntu-24.04-arm","macos-latest"] probe_os=["vanlid-pc-windows","windows-11-arm"] swtpm_runners=["vanlid-pc-linux","ubuntu-24.04-arm"] linux_runner=vanlid-pc-linux'
checkonly pc-on-push "EVENT=push GO=true MOBILE=true HEAVY=false NOW=1000000 REPO=pqvolt/pqvolt $PCON" 'swtpm_runners=["vanlid-pc-linux"] linux_runner=vanlid-pc-linux'
checkonly pc-linux-only "$P PC_RUNNER=on PC_RUNNER_SEEN=999700 PC_RUNNER_OS=linux" 'probe_os=["windows-latest","windows-11-arm"] swtpm_runners=["vanlid-pc-linux","ubuntu-24.04-arm"] linux_runner=vanlid-pc-linux'
checkonly pc-fork-pr "$P $PCON HEAD_REPO=someone/nvolt-pkcs11" 'probe_os=["windows-latest","windows-11-arm"] swtpm_runners=["ubuntu-latest","ubuntu-24.04-arm"] linux_runner=ubuntu-latest'
checkonly pc-stale "$P PC_RUNNER=on PC_RUNNER_SEEN=999000 PC_RUNNER_OS=linux,windows" 'linux_runner=ubuntu-latest'
checkonly pc-switched-off "$P PC_RUNNER=off PC_RUNNER_SEEN=999700 PC_RUNNER_OS=linux,windows" 'linux_runner=ubuntu-latest'
checkonly pc-bad-seen "$P PC_RUNNER=on PC_RUNNER_SEEN=99x PC_RUNNER_OS=linux" 'linux_runner=ubuntu-latest'
checkonly pc-future-seen "$P PC_RUNNER=on PC_RUNNER_SEEN=9999999 PC_RUNNER_OS=linux" 'linux_runner=ubuntu-latest'
# Mac runner label (vanlid/github-runners mac/), same clock.
MACON="MAC_RUNNER=on MAC_RUNNER_SEEN=999700"
checkonly mac-off "$P" 'native_os=["windows-latest","windows-11-arm","ubuntu-24.04-arm","macos-latest"] probe_os=["windows-latest","windows-11-arm"] swtpm_runners=["ubuntu-latest","ubuntu-24.04-arm"] linux_runner=ubuntu-latest mac_runner=macos-latest'
checkonly mac-on "$P $MACON HEAD_REPO=pqvolt/pqvolt" 'native_os=["windows-latest","windows-11-arm","ubuntu-24.04-arm","vanlid-mac"] probe_os=["windows-latest","windows-11-arm"] swtpm_runners=["ubuntu-latest","ubuntu-24.04-arm"] linux_runner=ubuntu-latest mac_runner=vanlid-mac'
checkonly mac-on-push "EVENT=push GO=true MOBILE=true HEAVY=true NOW=1000000 REPO=pqvolt/pqvolt $MACON" 'mac_runner=vanlid-mac'
checkonly dependabot-hosted "$P $MACON $PCON HEAD_REPO=pqvolt/pqvolt ACTOR=dependabot[bot]" 'linux_runner=ubuntu-latest mac_runner=macos-latest'
checkonly mac-pc-on "$P $MACON $PCON HEAD_REPO=pqvolt/pqvolt" 'native_os=["vanlid-pc-windows","windows-11-arm","ubuntu-24.04-arm","vanlid-mac"] probe_os=["vanlid-pc-windows","windows-11-arm"] swtpm_runners=["vanlid-pc-linux","ubuntu-24.04-arm"] linux_runner=vanlid-pc-linux mac_runner=vanlid-mac'
checkonly mac-on-pc-stale "$P $MACON PC_RUNNER=on PC_RUNNER_SEEN=999000 PC_RUNNER_OS=linux HEAD_REPO=pqvolt/pqvolt" 'linux_runner=ubuntu-latest mac_runner=vanlid-mac'
checkonly mac-native-macos "EVENT=workflow_dispatch ONLY=native-macos NOW=1000000 REPO=pqvolt/pqvolt $MACON" 'run_native=true run_swtpm=false run_tpm2=false run_probe=false run_android=false run_ios=false run_emulator=false run_ios_ui=false test_variants=["software"] native_os=["vanlid-mac"]'
checkonly mac-fork-pr "$P $MACON HEAD_REPO=someone/nvolt-pkcs11" 'mac_runner=macos-latest'
checkonly mac-stale "$P MAC_RUNNER=on MAC_RUNNER_SEEN=999000" 'mac_runner=macos-latest'
checkonly mac-switched-off "$P MAC_RUNNER=off MAC_RUNNER_SEEN=999700" 'mac_runner=macos-latest'
checkonly mac-no-seen "$P MAC_RUNNER=on" 'mac_runner=macos-latest'
checkonly mac-bad-seen "$P MAC_RUNNER=on MAC_RUNNER_SEEN=-5" 'mac_runner=macos-latest'
checkonly mac-future-seen "$P MAC_RUNNER=on MAC_RUNNER_SEEN=9999999" 'mac_runner=macos-latest'
checkonly unknown "$D ONLY=fast,bogus" "unknown group 'bogus'"
checkonly injection "$D ONLY=fast;id" "invalid group name"
checkonly empty-item "$D ONLY=fast,,ios" "invalid group name"

exit $fail
