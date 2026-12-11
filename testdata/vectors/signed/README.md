# Signed-vault vectors (schema `pqvolt-signed-vector/1`) — TEST ONLY — private keys are public

Every seed, private key and master key in these files is published. Never use
them, or anything derived from them, to protect real data.

Cross-platform contract for the signed-vault primitives and file formats of release
1.0.25.3 (spec `docs/superpowers/specs/2026-12-08-signed-vault-design.md`, plans S1 and S2). The
formats below are frozen at the 25.3 release. Produced by
`go run ./internal/tools/gensigvectors` and committed; the generator writes
missing files only (`-force` replaces them, which invalidates every
implementation that pinned them). All kinds are deterministic except the two
signing-seed wraps (randomized encapsulation; decrypt-only, like the wraps in
`../`) and the small signed vault (check-only). Checked by `pkg/core/sigvectors` (`Check`, `CheckDir`): the Go tests
run it on this directory, and the apps will run it through `pkg/mobile` (S4).

These files live in a subdirectory so the 13-file `nvolt-vector/1` set in
`testdata/vectors/*.json` (and everything that globs it: `pkg/core`,
`internal/tools/genvectors`, `pkg/mobile` `RunVectors`, the apps' vector
tests) is unchanged.

| File | `kind` | What it pins |
|---|---|---|
| `sign-derive.json` | `sign` | signing key from a seed, fingerprint, deterministic signature |
| `env-key.json` | `env-key` | environment signing seed and key from a master key, master-key ID |
| `vault-id.json` | `vault-id` | vault ID and short form of a root key |
| `canon.json` | `canon` | canonical JSON: accepted inputs with output, rejected inputs |
| `signed-file.json` | `signed-file` | signed-file message and embedded signatures, hashes, negatives |
| `signing-seed-wrap-p256.json` | `signing-seed-wrap` | signing seed wrapped to the `p256-default.json` machine |
| `signing-seed-wrap-rsa.json` | `signing-seed-wrap` | signing seed wrapped to the `rsa-default.json` machine |
| `vault-small.json` | `signed-vault` | a small signed project vault (plan S2 file formats), check-only |

## Common fields

All binary values are standard base64 (RFC 4648, with padding). Length
prefixes are big-endian: `lp16(x)` = uint16 length then bytes, `lp32(x)` =
uint32 length then bytes. `HKDF(ikm, label)` is HKDF-SHA256 with no salt,
info = the ASCII label, 32 bytes of output.

| Field | Meaning |
|---|---|
| `schema` | `"pqvolt-signed-vector/1"` |
| `test_only` | always `true` |
| `name`, `kind` | file name without `.json`; one of the kinds above |
| `description` | starts with `TEST ONLY — private keys are public.` |

A public key `{ed25519, mldsa65}` is a 32-byte Ed25519 public key and a
1952-byte packed ML-DSA-65 public key. A signature `{ed25519, mldsa65}` is
64 + 3309 bytes.

## Derivations

- **Signing key from a 32-byte seed:** Ed25519 seed = `HKDF(seed, "pqvolt/sign/ed25519/v1")`
  (RFC 8032 key from that seed); ML-DSA-65 seed ξ = `HKDF(seed, "pqvolt/sign/ml-dsa-65/v1")`
  (FIPS 204 `ML-DSA.KeyGen_internal(ξ)`).
- **Signing:** Ed25519 (RFC 8032) and ML-DSA-65 (FIPS 204 `ML-DSA.Sign`, the
  **deterministic** variant, rnd = 32 zero bytes, context string `pqvolt/v1`) over the same
  message. A signature is valid only if BOTH halves verify (with that context).
- **Fingerprint:** `"SHA256:" + base64(SHA-256("pqvolt/sign-pub/v1" || lp16(ed25519) || lp16(mldsa65)))`.
- **Environment signing seed:** `HKDF(master_key, "pqvolt/env-signing-seed/v1")`, then the
  signing key of that seed. No project or environment name is bound.
- **Master-key ID:** lowercase hex of `HMAC-SHA256(key = master_key, msg = "pqvolt/master-key-id/v1")`,
  first 32 characters (128 bits).
- **Vault ID:** `"pqv1-"` + lowercase unpadded base32 (RFC 4648 alphabet) of
  `SHA-256("pqvolt/vault-id/v1" || lp16(root.ed25519) || lp16(root.mldsa65))`: 52 characters
  `[a-z2-7]`. **Short form:** the first 20 characters after `pqv1-`, uppercase, in groups of 4
  joined by `-` (display only; code compares full IDs).
- **Canonical JSON:** RFC 8785 (JCS) restricted to: object keys ASCII and unique, members
  sorted by key bytes; numbers integers in ±(2^53−1) with no fraction, exponent, leading zero,
  `+` or `-0`; strings valid UTF-8 without lone surrogate escapes, escaped as `\"`, `\\`, `\b`,
  `\f`, `\n`, `\r`, `\t`, other code points below 0x20 as `\u00xx` (lowercase hex), everything
  else literal; `true`, `false`, `null`; no whitespace; exactly one value; nesting at most 64.
- **Signed file:** `content` = canonical JSON of the file without its top-level signature members
  `sig`, `env_sig`, `prev_env_sig`, `root_sig`, `sigs`. The message is
  `"pqvolt/signed-file/v1" || 0x00 || role || 0x00 || lp16(vault_id) || lp16(path) || lp32(content)`.
  Roles and their members: `member` → `sig` (with `signer`), `env` → `env_sig`, `prev-env` →
  `prev_env_sig`, `root` → `root_sig`, `record` → `sigs` (array, one entry per signer). Each
  member is `{signer?, ed25519, mldsa65}` (base64). `path` is the logical path (non-empty,
  `/`-separated, no leading `/`, no `\`, no empty/`.`/`..` segment, no control characters, at
  most 1024 bytes). `hash` = `"sha256:" + hex(SHA-256(content))`; `file_hash` =
  `"sha256:" + hex(SHA-256(canonical JSON of the whole file))`.
- **Self-wrapped signing seed:** the hybrid-v1 combiner of `../README.md` ("How to open one")
  with the info prefix `pqvolt/wrap/signing-seed/v1` instead of `nvolt/wrap/v2`, context
  machine ID = `machine_id`, project = `""`, environment = `""`.

## Per-kind fields and how to verify

**`sign`**: `seed_b64`; derive the key and check `ed25519_public_b64`, `mldsa65_public_b64`,
`fingerprint`; sign `message_b64` and check that the bytes equal `signature`, and that
`signature` verifies.

**`env-key`**: `master_key_b64`; check `env_seed_b64`, `public` (the key of that seed),
`master_key_id` and `secret_key_b64` (HKDF-SHA256 label `pqvolt/secret-key/v1`: the AES-256-GCM key of the
environment's secrets; the master key itself is never an AES key in a signed vault).

**`vault-id`**: `root`; check `vault_id` and `short`.

**`canon`**: every `accept[i].in` canonicalizes to `accept[i].out` (and `out` to itself); every
`reject[i]` (a string) and `reject_b64[i]` (raw bytes that are not valid UTF-8) is refused.

**`signed-file`**: verify the `role` signature of `file` (a JSON object, deliberately not in
canonical order) for `vault_id` and `path` with `public`: it must verify and its signer must be
`signer`. Check `hash` and `file_hash`. Each entry of `negatives` replaces the fields it has
(`vault_id`, `path`, `role`, `file`) and must fail; `why` says what changed.

**`signing-seed-wrap`**: `classical` (as in `nvolt-vector/1`: `key_type`,
`private_key_format`, `private_key`, `public_key_spki_b64`), `pq {seed_b64,
encapsulation_key_b64}` (64-byte ML-KEM-768 seed; check the encapsulation key), `machine_id`,
`wrapped {scheme "hybrid-v1", classical {alg, public_key_fingerprint, ct}, pq {alg,
public_key_fingerprint, ct}, nonce, wrapped_seed}`. Open it as above: it must give
`expected_seed_b64`, whose signing key's public key is `expected_public`. It must NOT open for
another machine ID, nor as a master-key wrap (prefix `nvolt/wrap/v2`).

**`signed-vault`**: `layout` (`"project"`), `files` (logical path → exact file content, a
string), `pinned_vault_id`, `machine {id, classical, pq}` (TEST-ONLY keys of one member, fields
as in `signing-seed-wrap`), `expect {members: [{machine_id, status}], secret {env, key, value}}`,
`negatives: [{why, swap?: [path, path], delete_member?: {path, member}, set_string?: {path,
field, value}, pinned_vault_id?}]`. Write every file under `<tmp>/.nvolt/` (the content root of
a project vault), pin `pinned_vault_id`, then: the vault ID from `members/genesis.json` must
equal it; every file must verify by the rules of "Signed vault files" below with nothing
ignored; every member must have its `status`; the machine's wrap in `expect.secret.env` must
open with its keys to a key whose master-key ID is the wrap's and keyinfo's `key_id`; the secret
must decrypt to `expect.secret.value`. Each negative changes the files (swap two contents,
delete a top-level member, set a top-level string) or the pinned ID, and the check must then
fail. Not regenerated byte for byte (random root key, wraps and nonces).

## Signed vault files (plan S2)

Logical paths are relative to the content root: the org repo root, or a project vault's
`.nvolt/.nvolt/` (CLI) or `.nvolt/` (older app layout). An org vault's project files carry
`<project>/`; a project vault's do not. Every JSON file is written with `canon.Indent`
(canonical member order, signatures last); verification never depends on whitespace or order.

| Logical path | Content | Signatures |
|---|---|---|
| `machines/<id>.json` | machine file + `signing` block | `sig` by `<id>` itself (self-signature) |
| `machines/!requires-nvolt-hybrid.json` | hybrid marker | none (exact content) |
| `machines/!requires-pqvolt-signed.json` | signed marker | none (exact content) |
| `members/genesis.json` | genesis | `root_sig` (throwaway root key) |
| `members/vouch-<id>-<h16>.json` | vouch | `sigs[]` by a member |
| `members/removal-<id>-<h16>.json` | removal | `sigs[]` by a member |
| `members/readmit-<id>-<h16>.json` | re-admission | `sigs[]` by a member |
| `policy.json` | `{"min_scheme":"hybrid","signed":true}` | `sig` by a member |
| `<project>/wrapped_keys/<env>/<id>.json` | wrap, `version` 3, `key_id` | `sig` member + `env_sig` |
| `<project>/secrets/<env>/<KEY>.enc.json` | secret, `version` 3 | `sig` member + `env_sig` |
| `<project>/keyinfo/<env>.json` | environment key record | `sig` member + `env_sig` (+ `prev_env_sig` after a rotation) |
| `<project>/rotation-pending/<env>.json` | pending removals of one env | `sig` member + `env_sig` |

`<h16>` = the first 16 hex digits after `sha256:` of the record hash (`hash` above: content
without signatures). A record whose name does not match its type, machine ID and hash is
refused. `env_sig` is by the environment key of the master key the file's `key_id` names (the
current key or one of `keyinfo.history`).

- **Machine `signing` block:** `{"v":1, "public":{"ed25519","mldsa65"}, "fingerprint":
  "<signing fingerprint>", "wrapped_seed":{"scheme":"hybrid-v1", "classical":{"alg",
  "public_key_fingerprint","ct"}, "pq":{...}, "nonce", "wrapped"}}`. The wrapped seed's
  fingerprints must equal the file's `fingerprint` and `pq.fingerprint`, and those must be the
  fingerprints of `public_key` and `pq.public_key`.
- **Member entry:** `{"machine_id", "signing": {"ed25519","mldsa65"} | null, "public_key_fp",
  "pq_fp"}` (`null`: a pending member of an opted-in vault).
- **Genesis:** `{"type":"genesis","v":1,"format":"pqvolt-signed/1","layout":"org"|"project",
  "root":{...},"members":[...],"created_at"}`; vault ID = vault ID of `root`.
- **Vouch:** `{"type":"vouch","v":1,"member":{...},"created_at"}`.
- **Removal:** `{"type":"removal","v":1,"member":{...},"access":["<label>",...],
  "keep":[{"path","hash":"<file_hash>"},...],"created_at"}`.
- **Re-admission:** `{"type":"readmit","v":1,"member":{...},"removal":"<removal hash>","created_at"}`.
- **Wrap (version 3):** the version-2 hybrid wrap fields (`scheme` `hybrid-v1` only) plus
  `"key_id"` = master-key ID of the wrapped key.
- **Secret (version 3):** `{"version":3,"key_id","data":"<b64 ct||tag>","nonce":"<b64 12 bytes>"}`,
  AES-256-GCM with AAD `"pqvolt/secret/v1" || lp16(project) || lp16(env) || lp16(key) ||
  lp16(key_id)` (`project` is `""` in a project vault).
- **Keyinfo:** `{"v":1,"project","env","key_id","env_public":{...},"prev"?:{"key_id","env_public"},
  "history"?:[{"key_id","env_public"},...],"rotated_by","rotated_at"}`; `history` is every
  earlier key, oldest first, and `prev` its last entry; after a rotation `prev_env_sig` is by
  `prev.env_public`.
- **Rotation-pending:** `{"v":1,"project","env","removed":[{"machine_id","removed_at","removed_by"}]}`.

Go reference: `pkg/core/sign`, `pkg/core/canon`, `pkg/core/signedfile`,
`hybrid.WrapSigningSeed` / `UnwrapSigningSeed`, `pkg/core/members`, `pkg/core/vaultops`
(`Signed`), checker `pkg/core/sigvectors`.
