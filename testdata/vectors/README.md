# Golden vectors (schema `nvolt-vector/1`) — TEST ONLY — private keys are public

Every private key and ML-KEM seed in these files is published. Never use them,
or anything derived from them, to protect real data.

Cross-platform contract for the v2 hybrid wrap (`hybrid-v1`). Produced once by
`go run ./internal/tools/genvectors` and committed; the generator refuses to
overwrite existing files (`-force` replaces them, which invalidates every
implementation that pinned them). The Go core (`pkg/core/vectors_test.go`) and
the Android/iOS apps (through `pkg/mobile`) must all open every file here and
recover `expected_master_key`.

The direction is decrypt-only: ML-KEM encapsulation is randomized, so a wrap
cannot be reproduced byte for byte; instead each file carries a wrap made once
and the key it must open to.

| File | classical key | project | environment |
|---|---|---|---|
| `rsa-default.json` | `rsa` | `demo` | `default` |
| `rsa-prod.json` | `rsa` | `""` (project vault) | `prod` |
| `p256-default.json` | `p256` | `demo` | `default` |
| `p256-prod.json` | `p256` | `""` (project vault) | `prod` |
| `p384-default.json` | `p384` | `demo` | `default` |
| `p521-default.json` | `p521` | `demo` | `default` |
| `x25519-default.json` | `x25519` | `demo` | `default` |
| `rsa3072-default.json` | `rsa` (3072-bit) | `demo` | `default` |
| `rsa4096-default.json` | `rsa` (4096-bit) | `demo` | `default` |
| `p256-classical-default.json` | `p256`, classical-only | `demo` | `default` |
| `p384-classical-default.json` | `p384`, classical-only | `demo` | `default` |
| `p521-classical-default.json` | `p521`, classical-only | `demo` | `default` |
| `x25519-classical-default.json` | `x25519`, classical-only | `demo` | `default` |

The first four are the rc1 set. rc2 added five hybrid vectors (item 20) and four
classical-only vectors (item 20F: `scheme` `classical-v1`, no ML-KEM part; the
vector has no `pq` object). `pkg/mobile` `RunVectors` returns `ok 13` on the full directory. Re-running the
generator keeps existing files and only writes missing ones.

Signed-vault vectors (release 1.0.25.4, schema `pqvolt-signed-vector/1`: hybrid
signatures, environment key, vault ID, canonical JSON, signed files, self-wrapped
signing seeds) live in the subdirectory `signed/` with their own README. Nothing
that globs `testdata/vectors/*.json` sees them, so the 13-file set above is unchanged.

## Fields

All binary values are standard base64 (RFC 4648, with padding) unless noted.

| Field | Meaning |
|---|---|
| `schema` | `"nvolt-vector/1"` |
| `test_only` | always `true`: the keys are public |
| `name`, `description` | human-readable; `description` starts with `TEST ONLY — private keys are public.` |
| `classical.key_type` | `"rsa"`, `"p256"`, `"p384"`, `"p521"` or `"x25519"` |
| `classical.private_key_format` | `"pem-pkcs1"`: `private_key` is a PEM `RSA PRIVATE KEY` (PKCS#1) string (RSA-2048, 3072 or 4096). `"p256-scalar-b64"` / `"p384-scalar-b64"` / `"p521-scalar-b64"`: the big-endian private scalar (32 / 48 / 66 bytes), base64. `"x25519-scalar-b64"`: the 32-byte X25519 private key (RFC 7748), base64 |
| `classical.private_key` | the private key, encoded per the format above |
| `classical.public_key_spki_b64` | PKIX/SPKI DER of the public key |
| `pq.alg` | `"ml-kem-768"` |
| `pq.seed_b64` | 64-byte ML-KEM-768 seed (FIPS 203 `d \|\| z`); derive the decapsulation key from it |
| `pq.encapsulation_key_b64` | 1184-byte encapsulation key derived from the seed (check it) |
| `context.machine_id`, `.project`, `.environment` | the binding context. `project` is `""` for a project (`.nvolt`) vault |
| `wrap_file` | the v2 wrap file exactly as stored at `wrapped_keys/<environment>/<machine_id>.json` (a JSON object, not a string) |
| `expected_master_key` | the 32-byte master key the wrap must open to |

`wrap_file` fields: `version` (2), `scheme` (`hybrid-v1`), `machine_id`,
`classical {alg, public_key_fingerprint, ct}`, `pq {alg, public_key_fingerprint, ct}`,
`nonce` (12 bytes), `wrapped_key` (ciphertext + 16-byte GCM tag), `granted_by`, `granted_at`.
`classical.alg` is `rsa-oaep-sha256` (ct = RSA-OAEP-SHA256 of a 32-byte share, no label)
or `p256-ecdh` (ct = ephemeral uncompressed P-256 point, 65 bytes; share = ECDH x-coordinate, 32 bytes),
`p384-ecdh` (97-byte point; 48-byte share), `p521-ecdh` (133-byte point; 66-byte share)
or `x25519` (ct = ephemeral X25519 public key, 32 bytes; share = X25519 output, 32 bytes, all-zero rejected).
The share length is checked per alg. The HKDF info / AAD below is the same for every scheme
(the alg string is not part of it).

### Classical-only wraps (`scheme` = `classical-v1`)

EC/X25519 machines without an ML-KEM key in a vault with policy v1 get a
version-2 wrap file with `scheme` `classical-v1`, `classical {alg, public_key_fingerprint, ct}`
(alg `p256-ecdh`, `p384-ecdh`, `p521-ecdh` or `x25519`; never `rsa-oaep-sha256`, since RSA
without ML-KEM keeps the upstream v1 format) and NO `pq` member. To open one:

1. `c` = ECDH / X25519 of the machine key with `classical.ct` (share length per alg as above).
2. `info = "nvolt/wrap/classical-v1"` followed by, for each of `machine_id`, `project`,
   `environment`, `classical_ct`: a uint16 big-endian length, then the bytes.
3. `KEK = HKDF-SHA256(ikm = c, salt = none, info, 32 bytes)`.
4. `master = AES-256-GCM-open(KEK, nonce, wrapped_key, aad = info)`.

A vault with policy `hybrid` never writes these files.

## How to open one

1. Parse the file; load the classical private key and derive the ML-KEM key from `pq.seed_b64`.
2. `c` = recover the classical share from `wrap_file.classical.ct` (RSA-OAEP-SHA256 decrypt, or ECDH / X25519 with the ephemeral public key).
3. `ss` = ML-KEM-768 decapsulate `wrap_file.pq.ct`.
4. `info = "nvolt/wrap/v2"` followed by, for each of `machine_id`, `project`, `environment`,
   `classical_ct`, `pq_ct` (raw bytes of the two ciphertexts): a uint16 big-endian length, then the bytes.
5. `KEK = HKDF-SHA256(ikm = c || ss, salt = none, info, 32 bytes)`.
6. `master = AES-256-GCM-open(KEK, nonce, wrapped_key, aad = info)`; it must equal `expected_master_key`.

Opening with a different `project`, `environment` or `machine_id` must fail (context binding);
the Go test checks all three.
Go reference: `vaultops.Vault.Unwrap` and `hybrid.Unwrap`.

## Machine codes (`machine-code/machine-codes.json`, schema `nvolt-machine-code/1`)

The combined machine fingerprint (25.3, machine QR for approving) of each
vector's keys, in its short form. It lives in a subdirectory so the wrap-vector
count above stays 13. To compute one:

1. `msg = "nvolt/machine-fingerprint/v1"` followed by, for each of the classical
   public key (SPKI DER, `classical.public_key_spki_b64`), the pq algorithm
   (`"ml-kem-768"`) and the pq public key (`pq.encapsulation_key_b64`, 1184 bytes):
   a uint16 big-endian length, then the bytes. A classical-only machine has an
   empty algorithm and an empty pq key (two zero lengths).
2. `fp = SHA-256(msg)`.
3. The code is the first 100 bits of `fp` (most significant bit first) as 20
   Crockford base32 characters (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), in five
   dash-separated groups of four: `PX2W-YMBW-CDFX-KMH8-YBF0`.

Go reference: `hybrid.MachineFingerprint`, `hybrid.MachineCode`; from a
machine record: `vaultops.MachineCode`. Checked by `pkg/core` `TestMachineCodeVectors`.

## Machine codes v2 (`machine-code/machine-codes-v2.json`, schema `nvolt-machine-code/2`)

Signed vaults (review 25.4): approving a machine by its code also approves the
signing key a vouch pins, so the code of a machine record with a signing block
covers its signing public keys too. Unsigned vaults and machines without a
signing block keep the v1 code above. Each hybrid vector gets a test signing key:
`signing_seed_hex = SHA-256("nvolt test machine-code v2 signing seed/" + vector)`,
the Ed25519 and ML-DSA-65 public keys derived from it as in `signed/` (both listed,
base64). To compute the code:

1. `msg = "nvolt/machine-fingerprint/v2"` followed by, for each of the classical
   public key (SPKI DER), the pq algorithm (`"ml-kem-768"`), the pq public key,
   the Ed25519 signing public key (32 bytes) and the ML-DSA-65 signing public key
   (1952 bytes): a uint16 big-endian length, then the bytes.
2. `fp = SHA-256(msg)`; the code is formed from `fp` as for v1.

Go reference: `hybrid.MachineCodeV2`; from a machine record: `vaultops.MachineCodeV2`
(`vaultops.ApprovalCode` picks v1 or v2). Checked by `pkg/core` `TestMachineCodeV2Vectors`;
one code was cross-checked with an independent Python implementation.
