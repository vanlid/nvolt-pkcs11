#!/bin/sh
# Per-job picker of ci.yml's `gate` job (rc2 item 27 I follow-up): turns the
# go/mobile/heavy decision plus the workflow_dispatch input `only` into one
# run_<job> output per job and the matrix lists of the matrix jobs.
#
# Env: EVENT (github.event_name), ONLY (github.event.inputs.only, comma list),
#      GO, MOBILE, HEAVY (true|false, from ci-changed.sh and the decide step).
#
# On any event except workflow_dispatch, or with ONLY empty/all, the result is
# the light/heavy behaviour: checks, go-test (both variants), build-tags,
# tpm-swtpm, tpm2-pkcs11 = go; test-native, windows-tpm-probe = go && heavy;
# android, ios, forgejo, gitlab = mobile; android-emulator, ios-ui = mobile && heavy.
#
# Groups of ONLY (an unknown name fails the gate; ONLY is only ever read from the
# environment, never interpolated into a script):
#   all                  everything (default)
#   fast                 checks, unit, softhsm (the former single `test` job)
#   checks               checks (fixture tests, cgo-free builds, vet)
#   unit                 go-test, software build (internal/cli shards + rest)
#   softhsm              go-test, -tags pkcs11 build against SoftHSM2 (shards + rest)
#   build-tags           build-tags
#   native               test-native, every OS
#   native-windows       test-native on windows-latest and windows-11-arm
#   native-macos         test-native on macos-latest
#   native-linux-arm     test-native on ubuntu-24.04-arm
#   swtpm                tpm-swtpm (ubuntu-latest and ubuntu-24.04-arm)
#   tpm2                 tpm2-pkcs11
#   tpm-probe            windows-tpm-probe
#   android              android
#   android-emulator     android-emulator
#   ios                  ios
#   ios-ui               ios-ui
#   forgejo              forgejo (pkg/mobile against a Forgejo container)
#   gitlab               gitlab (pkg/mobile against gitlab.com; skips without secrets)
#   go                   fast (checks unit softhsm), build-tags, native, swtpm,
#                        tpm2, tpm-probe
#   mobile               android, android-emulator, ios, ios-ui, forgejo, gitlab
#
# PC runner (vanlid/github-runners pc/): with repo variable PC_RUNNER=on, the
# PC's dispatcher alive (PC_RUNNER_SEEN, epoch seconds it refreshes every 5
# min, at most 15 min old) and the run not from a fork, jobs that would run on
# ubuntu-latest / windows-latest run on the PC labels instead, for the OS
# families the dispatcher serves (PC_RUNNER_OS, e.g. linux or linux,windows).
# Anything else keeps the GitHub-hosted labels. Env: PC_RUNNER, PC_RUNNER_SEEN,
# PC_RUNNER_OS, HEAD_REPO (pull request head repo, empty otherwise), ACTOR
# (github.actor; dependabot[bot] counts like a fork), REPO, NOW
# (tests only). Outputs linux_runner; native_os, probe_os, swtpm_runners use
# the PC labels too.
#
# Mac runner (vanlid/github-runners mac/): likewise with MAC_RUNNER=on and
# MAC_RUNNER_SEEN (the Mac host service's heartbeat, every 5 min) at most 15
# min old and not a fork, macOS jobs run on vanlid-mac (an on-demand Tart VM on
# the Mac mini) instead of macos-latest. Env: MAC_RUNNER, MAC_RUNNER_SEEN.
# Output mac_runner (ios, ios-ui); native_os uses it too.
set -u

known=" all fast checks unit softhsm build-tags native native-windows native-macos native-linux-arm swtpm tpm2 tpm-probe android android-emulator ios ios-ui forgejo gitlab go mobile "

sel=" "
mode=default
if [ "${EVENT:-}" = workflow_dispatch ]; then
	list=$(printf '%s' "${ONLY:-}" | tr -d ' \t\r\n')
	[ -n "$list" ] || list=all
	oldifs=$IFS
	IFS=,
	# shellcheck disable=SC2086 # split on commas on purpose
	set -- $list
	IFS=$oldifs
	for g in "$@"; do
		case "$g" in
		*[!a-z0-9-]* | '') echo "::error::ci.yml input only: invalid group name (allowed: all fast checks unit softhsm build-tags native native-windows native-macos native-linux-arm swtpm tpm2 tpm-probe android android-emulator ios ios-ui forgejo gitlab go mobile)" >&2; exit 1 ;;
		esac
		case "$known" in
		*" $g "*) sel="$sel$g " ;;
		*) echo "::error::ci.yml input only: unknown group '$g' (allowed:${known}comma separated)" >&2; exit 1 ;;
		esac
	done
	case "$sel" in *" all "*) ;; *) mode=only ;; esac
fi

has() { case "$sel" in *" $1 "*) return 0 ;; esac; return 1; }
b() { if "$@"; then echo true; else echo false; fi; }
go=${GO:-true} mobile=${MOBILE:-true} heavy=${HEAVY:-false}

if [ "$mode" = default ]; then
	checks=$go unit=$go softhsm=$go build_tags=$go swtpm=$go tpm2=$go
	[ "$go" = true ] && [ "$heavy" = true ] && native=true || native=false
	probe=$native
	android=$mobile ios=$mobile forgejo=$mobile gitlab=$mobile
	[ "$mobile" = true ] && [ "$heavy" = true ] && emu=true || emu=false
	ios_ui=$emu
	nwin=$native nmac=$native narm=$native
	swtpm_runners='["ubuntu-latest"]'
	[ "$heavy" = true ] && swtpm_runners='["ubuntu-latest","ubuntu-24.04-arm"]'
else
	fam_go=$(b has go) fam_mob=$(b has mobile)
	fast=$(b has fast); [ "$fam_go" = true ] && fast=true
	checks=$(b has checks) unit=$(b has unit) softhsm=$(b has softhsm)
	if [ "$fast" = true ]; then checks=true unit=true softhsm=true; fi
	build_tags=$(b has build-tags); [ "$fam_go" = true ] && build_tags=true
	swtpm=$(b has swtpm); [ "$fam_go" = true ] && swtpm=true
	tpm2=$(b has tpm2); [ "$fam_go" = true ] && tpm2=true
	probe=$(b has tpm-probe); [ "$fam_go" = true ] && probe=true
	nwin=$(b has native-windows) nmac=$(b has native-macos) narm=$(b has native-linux-arm)
	if [ "$fam_go" = true ] || has native; then nwin=true nmac=true narm=true; fi
	native=false
	{ [ "$nwin" = true ] || [ "$nmac" = true ] || [ "$narm" = true ]; } && native=true
	android=$(b has android); [ "$fam_mob" = true ] && android=true
	ios=$(b has ios); [ "$fam_mob" = true ] && ios=true
	emu=$(b has android-emulator); [ "$fam_mob" = true ] && emu=true
	ios_ui=$(b has ios-ui); [ "$fam_mob" = true ] && ios_ui=true
	forgejo=$(b has forgejo); [ "$fam_mob" = true ] && forgejo=true
	gitlab=$(b has gitlab); [ "$fam_mob" = true ] && gitlab=true
	swtpm_runners='["ubuntu-latest","ubuntu-24.04-arm"]'
fi

# Self-hosted (PC / Mac) or GitHub-hosted (see the header). Values only ever compared.
now=${NOW:-$(date +%s)}
fresh() { # epoch seconds from a host's heartbeat variable: at most 15 min old (5 min clock skew)
	case "${1:-}" in '' | *[!0-9]*) return 1 ;; esac
	[ $((now - $1)) -le 900 ] && [ $((now - $1)) -ge -300 ]
}
own=false
{ [ -z "${HEAD_REPO:-}" ] || [ "${HEAD_REPO:-}" = "${REPO:-}" ]; } && own=true
# Dependabot PRs (user ruling 2026-12-12: "Dependabot to hosted runners") run on
# GitHub-hosted runners only, never on the Mac or the PC.
[ "${ACTOR:-}" = "dependabot[bot]" ] && own=false
lin=ubuntu-latest win=windows-latest mac=macos-latest
if [ "${PC_RUNNER:-}" = on ] && [ "$own" = true ] && fresh "${PC_RUNNER_SEEN:-}"; then
	case ",${PC_RUNNER_OS:-}," in *,linux,*) lin=vanlid-pc-linux ;; esac
	case ",${PC_RUNNER_OS:-}," in *,windows,*) win=vanlid-pc-windows ;; esac
fi
if [ "${MAC_RUNNER:-}" = on ] && [ "$own" = true ] && fresh "${MAC_RUNNER_SEEN:-}"; then
	mac=vanlid-mac
fi
swtpm_runners=$(printf '%s' "$swtpm_runners" | sed "s/\"ubuntu-latest\"/\"$lin\"/")

# Matrix lists (never empty: an unselected job is skipped by its `if`).
join() { # join the arguments as a JSON string array
	out=
	for x in "$@"; do out="$out${out:+,}\"$x\""; done
	echo "[$out]"
}
set --
[ "$nwin" = true ] && set -- "$@" "$win" windows-11-arm
[ "$narm" = true ] && set -- "$@" ubuntu-24.04-arm
[ "$nmac" = true ] && set -- "$@" "$mac"
[ $# -gt 0 ] || set -- "$win"
native_os=$(join "$@")
set --
[ "$unit" = true ] && set -- "$@" software
[ "$softhsm" = true ] && set -- "$@" pkcs11
[ $# -gt 0 ] || set -- software
test_variants=$(join "$@")
probe_os=$(join "$win" windows-11-arm)

for kv in run_checks=$checks run_unit=$unit run_softhsm=$softhsm run_build_tags=$build_tags run_native=$native run_swtpm=$swtpm \
	run_tpm2=$tpm2 run_probe=$probe run_android=$android run_ios=$ios run_emulator=$emu \
	run_ios_ui=$ios_ui "test_variants=$test_variants" "native_os=$native_os" "probe_os=$probe_os" "swtpm_runners=$swtpm_runners" "linux_runner=$lin" \
	"mac_runner=$mac" run_forgejo=$forgejo run_gitlab=$gitlab; do
	echo "$kv"
	if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$kv" >>"$GITHUB_OUTPUT"; fi
done
