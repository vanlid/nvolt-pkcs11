#!/usr/bin/env bash
# Source guard for the apps' secret text fields (rc2 fix "secret fields vs
# keyboard suggestions": the Android value field used the plain keyboard, so
# the IME suggestion strip showed the masked value). Fails when a text field
# in the apps could hold a secret without the keyboard options that keep it
# away from suggestions, autocorrect, IME learning and AutoFill.
#
# Usage: scripts/check-secret-fields.sh [--root DIR]
#   --root  repository root (default: this script's repository)
# Exit 0: ok. Exit 1: problems (listed). Exit 2: usage error.
#
# Android (mobile/android/app/src/main/java):
#   - ui/SecretField.kt (SecretTextField, the only secret field) keeps:
#     KeyboardType.Password, autoCorrectEnabled = false, capitalization None,
#     PasswordVisualTransformation, password() semantics, and the
#     InterceptPlatformTextInput hook adding IME_FLAG_NO_PERSONALIZED_LEARNING
#     and TYPE_TEXT_FLAG_NO_SUGGESTIONS;
#   - the secret fields (labels below) are SecretTextField calls;
#   - every other TextField/OutlinedTextField/BasicTextField has a label on
#     the NOT-secret list below, and no other file masks by hand
#     (PasswordVisualTransformation outside SecretField.kt);
#   - MainActivity keeps FLAG_SECURE and the autofill exclusion.
# iOS (mobile/ios/Nvolt):
#   - the secret fields (accessibility identifiers below) exist;
#   - every SecureField, and every TextField/TextEditor whose identifier is
#     not on the NOT-secret list, carries autocorrectionDisabled,
#     textInputAutocapitalization(.never), keyboardType(.asciiCapable) and
#     textContentType(nil); a TextField/TextEditor also writingToolsBehavior(.disabled).
# A new field is therefore either a secret field with the options or added to
# a NOT-secret list here on purpose.
set -euo pipefail
export LC_ALL=C

root="$(cd "$(dirname "$0")/.." && pwd)"
while [ $# -gt 0 ]; do
	case "$1" in
	--root) root="$2"; shift 2 ;;
	*) echo "usage: $0 [--root DIR]" >&2; exit 2 ;;
	esac
done

exec python3 -I - "$root" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
problems = []

# --- Android -----------------------------------------------------------------
ANDROID_SECRET_LABELS = {"Value", "New value", "GitHub token", "Host token", ".env text"}
ANDROID_NOT_SECRET_LABELS = {"Name", "Repo URL", "Machine name", "User name", "Project name", "Environment name"}
ANDROID_REQUIRED = [
    "keyboardType = KeyboardType.Password",
    "autoCorrectEnabled = false",
    "capitalization = KeyboardCapitalization.None",
    "PasswordVisualTransformation()",
    "password()",
    "InterceptPlatformTextInput(",
    "IME_FLAG_NO_PERSONALIZED_LEARNING",
    "TYPE_TEXT_FLAG_NO_SUGGESTIONS",
    "hardenSecretEditorInfo(outAttributes)",
    "keyboardOptions = SecretKeyboardOptions",
]

src = root / "mobile/android/app/src/main/java"
kt = sorted(src.rglob("*.kt")) if src.is_dir() else []
if not kt:
    problems.append(f"android: no Kotlin sources under {src}")
secret_field = [p for p in kt if p.name == "SecretField.kt"]
if not secret_field:
    problems.append("android: ui/SecretField.kt (SecretTextField) is missing")
else:
    text = secret_field[0].read_text()
    for needle in ANDROID_REQUIRED:
        if needle not in text:
            problems.append(f"android: SecretField.kt lost `{needle}`")

def call_args(text, start):
    """The text of the call's argument list starting at the '(' at start."""
    depth = 0
    for i in range(start, len(text)):
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return text[start:]

def label_of(args, secret_call):
    if secret_call:
        m = re.search(r'label\s*=\s*(.+?),\s*\n', args)
        return re.findall(r'"([^"]*)"', m.group(1)) if m else []
    m = re.search(r'label\s*=\s*\{\s*Text\(\s*(.+?)\)\s*\}', args)
    return re.findall(r'"([^"]*)"', m.group(1)) if m else []

seen_secret = set()
for p in kt:
    rel = p.relative_to(root)
    text = p.read_text()
    if p.name != "SecretField.kt":
        for n, line in enumerate(text.splitlines(), 1):
            if "PasswordVisualTransformation" in line and not line.lstrip().startswith(("import", "//", "*")):
                problems.append(f"{rel}:{n}: masked by hand; use SecretTextField")
    if p.name == "SecretField.kt":
        continue  # the one wrapper; its options are checked above
    for m in re.finditer(r'\b(SecretTextField|OutlinedTextField|BasicTextField|TextField)\(', text):
        name = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        prefix = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
        if prefix.lstrip().startswith(("import", "//", "*", "fun ")) or "fun " in prefix:
            continue
        labels = label_of(call_args(text, m.end() - 1), name == "SecretTextField")
        if name == "SecretTextField":
            seen_secret.update(labels)
            continue
        if not labels:
            problems.append(f"{rel}:{line}: {name} without a literal label; cannot tell whether it holds a secret")
        for l in labels:
            if l in ANDROID_SECRET_LABELS:
                problems.append(f"{rel}:{line}: secret field \"{l}\" must be a SecretTextField")
            elif l not in ANDROID_NOT_SECRET_LABELS:
                problems.append(f"{rel}:{line}: {name} \"{l}\" is not on the NOT-secret list; "
                                "use SecretTextField or add it to scripts/check-secret-fields.sh")
for l in sorted(ANDROID_SECRET_LABELS - seen_secret):
    problems.append(f"android: no SecretTextField labelled \"{l}\"")
main = [p for p in kt if p.name == "MainActivity.kt"]
if main:
    mt = main[0].read_text()
    for needle in ("FLAG_SECURE", "IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS"):
        if needle not in mt:
            problems.append(f"android: MainActivity.kt lost `{needle}`")
else:
    problems.append("android: MainActivity.kt is missing")

# --- iOS ---------------------------------------------------------------------
IOS_SECRET_IDS = {"valueField", "tokenField", "hostTokenField", "dotenvField"}
IOS_NOT_SECRET_IDS = {"newKeyField", "repoURLField", "machineNameField", "hostUserField", "newProjectField", "newEnvField"}
IOS_COMMON = [
    ".autocorrectionDisabled(true)",
    ".textInputAutocapitalization(.never)",
    ".keyboardType(.asciiCapable)",
    ".textContentType(nil)",
]
IOS_VISIBLE = IOS_COMMON + [".writingToolsBehavior(.disabled)"]

isrc = root / "mobile/ios/Nvolt"
swift = sorted(isrc.rglob("*.swift")) if isrc.is_dir() else []
if not swift:
    problems.append(f"ios: no Swift sources under {isrc}")
seen_ids = set()
for p in swift:
    rel = p.relative_to(root)
    lines = p.read_text().splitlines()
    for i, line in enumerate(lines):
        m = re.match(r'\s*(SecureField|TextField|TextEditor)\(', line)
        if not m:
            continue
        kind = m.group(1)
        chain = []
        for nxt in lines[i + 1:]:
            s = nxt.strip()
            if not s.startswith("."):
                break
            chain.append(s)
        joined = "\n".join(chain)
        ident = re.search(r'\.accessibilityIdentifier\("([^"]+)"\)', joined)
        ident = ident.group(1) if ident else None
        if ident:
            seen_ids.add(ident)
        if kind != "SecureField" and ident in IOS_NOT_SECRET_IDS:
            continue
        if kind != "SecureField" and ident not in IOS_SECRET_IDS:
            problems.append(f"{rel}:{i + 1}: {kind} ({ident or 'no accessibilityIdentifier'}) is not on the "
                            "NOT-secret list; give it the secret options and list it in scripts/check-secret-fields.sh")
            continue
        for needle in (IOS_COMMON if kind == "SecureField" else IOS_VISIBLE):
            if needle not in joined:
                problems.append(f"{rel}:{i + 1}: secret {kind} ({ident}) lacks {needle}")
for ident in sorted(IOS_SECRET_IDS - seen_ids):
    problems.append(f"ios: secret field \"{ident}\" not found")

if problems:
    print("check-secret-fields: secret text fields without the keyboard/autofill protections:")
    for p in problems:
        print("  " + p)
    sys.exit(1)
print("check-secret-fields: ok (android: SecretTextField for " + ", ".join(sorted(ANDROID_SECRET_LABELS))
      + "; ios: " + ", ".join(sorted(IOS_SECRET_IDS)) + ")")
PY
