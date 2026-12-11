#!/usr/bin/env bash
# release-files.sh BINARIES_DIR UPLOAD_DIR
#
# Builds the flat set of files a release publishes, plus its SHA256SUMS, from
# what actions/download-artifact wrote (BINARIES_DIR/<name>/<name>; patterns
# pqvolt-* and wolfpkcs11-*). Run from the repository root (it reads
# install.sh and build/pkcs11/versions.env).
#
# Used by TWO jobs of release.yml, so their SHA256SUMS are byte-identical:
#   attest          attests UPLOAD_DIR/SHA256SUMS (25.3: SHA256SUMS is attested)
#   github-release  publishes UPLOAD_DIR and refuses when its SHA256SUMS digest
#                   differs from the one the attest job attested
# Files are COPIED (the attest job attests the originals by path afterwards).
#
# UPLOAD_DIR gets:
#   - every file under BINARIES_DIR (flattened; a duplicate name is an error)
#   - install.sh
#   - nvolt-windows-<arch>.exe: a byte-identical copy of each
#     pqvolt-windows-<arch>.exe (the old download name keeps working)
#   - wolfpkcs11-NOTICE.txt (GPLv2 notice for the standalone TPM modules)
#   - SHA256SUMS over all of the above, sorted by name in the C locale
# UPLOAD_DIR must not exist or be empty. Exit 0 ok, 1 error, 2 usage.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
  echo "usage: $0 BINARIES_DIR UPLOAD_DIR" >&2
  exit 2
fi
bin=$1
up=$2
[ -d "$bin" ] || { echo "release-files: $bin is not a directory" >&2; exit 1; }
mkdir -p "$up"
if [ -n "$(ls -A "$up")" ]; then
  echo "release-files: $up is not empty" >&2
  exit 1
fi

while IFS= read -r -d '' f; do
  name=$(basename "$f")
  if [ -e "$up/$name" ]; then
    echo "release-files: duplicate file name $name" >&2
    exit 1
  fi
  cp "$f" "$up/$name"
done < <(find "$bin" -type f -print0)

cp install.sh "$up/install.sh"
chmod +x "$up/install.sh"

# `nvolt` alias for Windows: install.sh symlinks nvolt -> pqvolt on unix, but a
# Windows user downloads the .exe by hand, so publish an identical copy under
# the old name (old download links and docs keep working). Unix assets need no
# copy: install.sh makes the alias.
for f in "$up"/pqvolt-windows-*.exe; do
  [ -e "$f" ] || continue
  cp "$f" "$up/nvolt-${f#"$up"/pqvolt-}"
done

# GPL hygiene for the standalone wolfpkcs11-tpm-<os>-<arch>.{so,dll} modules:
# wolfSSL / wolfTPM / wolfPKCS11 are GPLv2. One NOTICE covering all targets,
# with the pinned versions (single source of truth: versions.env) and a pointer
# to the build recipe as corresponding source.
# shellcheck source=build/pkcs11/versions.env
source build/pkcs11/versions.env
cat > "$up/wolfpkcs11-NOTICE.txt" <<EOF
The standalone wolfpkcs11-tpm-<os>-<arch>.{so,dll} modules published here are
self-contained PKCS#11 providers with wolfSSL and wolfTPM statically
linked into wolfPKCS11 (TPM 2.0 backed; Windows uses the native TBS API).

Components and pinned versions (tag and commit):
  wolfSSL     ${WOLFSSL_TAG}      https://github.com/wolfSSL/wolfssl      ${WOLFSSL_COMMIT}
  wolfTPM     ${WOLFTPM_TAG}      https://github.com/wolfSSL/wolfTPM      ${WOLFTPM_COMMIT}
  wolfPKCS11  ${WOLFPKCS11_TAG}   https://github.com/wolfSSL/wolfPKCS11   ${WOLFPKCS11_COMMIT}

License: GPLv2 (GNU General Public License, version 2). Each component is
distributed under the terms of the GPLv2; see each upstream repository for
the full license text and COPYING file. (wolfSSL additionally offers
commercial licensing.)

Corresponding source / build recipe: these modules are reproducible from
the pinned tags and commits above with build/pkcs11/build-module.sh in the
pqvolt repository (pqvolt/pqvolt), which fetches each component at its tag and links
them into the module.
EOF

# sha256sum (GNU, the runners) or shasum -a 256 (macOS, local tests): same
# "<hex>  <name>" format.
if command -v sha256sum >/dev/null 2>&1; then
  sum() { sha256sum -- "$@"; }
else
  sum() { shasum -a 256 -- "$@"; }
fi
(
  cd "$up"
  files=()
  for f in *; do
    [ "$f" = SHA256SUMS ] || files+=("$f")
  done
  sum "${files[@]}" > SHA256SUMS
)
