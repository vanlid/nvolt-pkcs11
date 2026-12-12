#!/usr/bin/env bash
# Fixture test of scripts/check-secret-fields.sh: copies of this tree's app
# sources pass; each regression (a dropped option, a plain field for a secret,
# an unknown field) fails with its message.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
script="$here/check-secret-fields.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/test-secret-fields.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

kt=mobile/android/app/src/main/java/dev/vanlid/pqvolt
fresh() {
	rm -rf "$tmp/r"
	mkdir -p "$tmp/r/mobile/android/app/src/main/java" "$tmp/r/mobile/ios"
	cp -R "$repo/mobile/android/app/src/main/java/." "$tmp/r/mobile/android/app/src/main/java/"
	cp -R "$repo/mobile/ios/Nvolt" "$tmp/r/mobile/ios/"
}
# expect_fail <case> <grep pattern>
expect_fail() {
	if "$script" --root "$tmp/r" >"$tmp/out" 2>&1; then
		cat "$tmp/out"; fail "$1: must fail"
	fi
	grep -q -- "$2" "$tmp/out" || { cat "$tmp/out"; fail "$1: missing message /$2/"; }
}
# edit <file> <python old> <python new>
edit() {
	python3 -I -c 'import sys; p,o,n=sys.argv[1:]; s=open(p).read(); assert o in s, o; open(p,"w").write(s.replace(o,n,1))' \
		"$tmp/r/$1" "$2" "$3"
}

# 1. the tree as it is passes
fresh
"$script" --root "$tmp/r" >"$tmp/out" 2>&1 || { cat "$tmp/out"; fail "clean tree must pass"; }

# 2. SecretTextField loses the learning flag
fresh
edit "$kt/ui/SecretField.kt" "or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING" ""
expect_fail "no learning flag" "lost .IME_FLAG_NO_PERSONALIZED_LEARNING"

# 3. the value field goes back to a plain OutlinedTextField
fresh
edit "$kt/ui/SecretScreen.kt" 'SecretTextField(
            value = value,
            onValueChange = { value = it },
            label = if (s.key == null) "Value" else "New value",' 'OutlinedTextField(
            value = value,
            onValueChange = { value = it },
            label = { Text(if (s.key == null) "Value" else "New value") },'
expect_fail "plain value field" 'secret field "Value" must be a SecretTextField'

# 4. a new, unlisted Android field
fresh
edit "$kt/ui/ReposScreen.kt" 'label = { Text("GitHub repo URL") }' 'label = { Text("Passphrase") }'
expect_fail "unlisted android field" '"Passphrase" is not on the NOT-secret list'

# 5. MainActivity drops the autofill exclusion
fresh
edit "$kt/MainActivity.kt" "window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS" ""
expect_fail "autofill" "lost .IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS"

# 6. the iOS value field loses autocorrection off
fresh
edit mobile/ios/Nvolt/UI/SecretView.swift "                    .autocorrectionDisabled(true)
                    .keyboardType(.asciiCapable)
                    .textContentType(nil)
                    .writingToolsBehavior(.disabled)" "                    .keyboardType(.asciiCapable)
                    .textContentType(nil)
                    .writingToolsBehavior(.disabled)"
expect_fail "ios value autocorrect" "secret TextField (valueField) lacks .autocorrectionDisabled(true)"

# 7. the iOS token field loses textContentType(nil)
fresh
edit mobile/ios/Nvolt/UI/SettingsView.swift "                    .textContentType(nil)
" ""
expect_fail "ios token content type" "secret SecureField (tokenField) lacks .textContentType(nil)"

# 8. a new, unlisted iOS TextField
fresh
edit mobile/ios/Nvolt/UI/ReposView.swift '.accessibilityIdentifier("repoURLField")' '.accessibilityIdentifier("passphraseField")'
expect_fail "unlisted ios field" "TextField (passphraseField) is not on the NOT-secret list"

echo "test-check-secret-fields: ok"
