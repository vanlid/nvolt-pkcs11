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

## Fields

All binary values are standard base64 (RFC 4648, with padding) unless noted.

| Field | Meaning |
|---|---|
| `schema` | `"nvolt-vector/1"` |
| `test_only` | always `true`: the keys are public |
| `name`, `description` | human-readable; `description` starts with `TEST ONLY — private keys are public.` |
| `classical.key_type` | `"rsa"` or `"p256"` |
| `classical.private_key_format` | `"pem-pkcs1"`: `private_key` is a PEM `RSA PRIVATE KEY` (PKCS#1) string, RSA-2048. `"p256-scalar-b64"`: `private_key` is the 32-byte big-endian P-256 private scalar, base64 |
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
or `p256-ecdh` (ct = ephemeral uncompressed P-256 point, 65 bytes; share = ECDH x-coordinate).

## How to open one

1. Parse the file; load the classical private key and derive the ML-KEM key from `pq.seed_b64`.
2. `c` = recover the classical share from `wrap_file.classical.ct` (RSA-OAEP-SHA256 decrypt, or ECDH with the ephemeral point).
3. `ss` = ML-KEM-768 decapsulate `wrap_file.pq.ct`.
4. `info = "nvolt/wrap/v2"` followed by, for each of `machine_id`, `project`, `environment`,
   `classical_ct`, `pq_ct` (raw bytes of the two ciphertexts): a uint16 big-endian length, then the bytes.
5. `KEK = HKDF-SHA256(ikm = c || ss, salt = none, info, 32 bytes)`.
6. `master = AES-256-GCM-open(KEK, nonce, wrapped_key, aad = info)`; it must equal `expected_master_key`.

Opening with a different `project`, `environment` or `machine_id` must fail (context binding);
the Go test checks all three.
Go reference: `vaultops.Vault.Unwrap` and `hybrid.Unwrap`.
