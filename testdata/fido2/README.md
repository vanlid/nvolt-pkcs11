# fido2 sealer cross-platform vectors (schema `nvolt-fido2-cross/1`) — TEST ONLY

The authenticator secret (`cred_random_b64`), credential ID and ML-KEM seed in
these files are published. Never use them to protect real data.

Contract (rc2 item 29): a seed sealed with the `fido2` sealer on Windows
(webauthn.dll, PRF mode) opens on macOS/Linux (libfido2) and the reverse.
`cross-v1.json` holds four blobs over ONE credential of a fake authenticator:
two sealed through the Windows path (webauthn.dll in PRF mode, emulated) and two
through the libfido2 path, each unbound (`NVPQ1`) and bound (`NVPQ2`).
`internal/keyprovider/seal_fido2_ctap_test.go` (`TestFIDO2CrossVectors`) opens
every blob with BOTH paths, checks the recorded hmac-secret salt and output, and
re-seals with the recorded salt and nonce through both paths to the same bytes.
The file is written once by `NVOLT_GEN_FIDO2_VECTORS=1 go test -run
TestGenerateFIDO2CrossVectors ./internal/keyprovider/` (never overwritten) and
its SHA-256 is pinned in `internal/compat` (`TestPinnedFIDO2CrossVectors`).

## How a blob is derived

1. The authenticator (CTAP 2.1 hmac-secret, one salt, user verified):
   `output = HMAC-SHA-256(cred_random, hmac_secret_salt)`.
2. Both clients send the WebAuthn PRF salt:
   `hmac_secret_salt = SHA-256("WebAuthn PRF" || 0x00 || salt)`.
   webauthn.dll does this itself in PRF mode; the libfido2 path computes it
   (`webauthnPRFSalt`). A client sending the raw salt derives another key.
3. `key = HKDF-SHA256(ikm = output, salt = none, info = "nvolt/seal/fido2|" + machine_id, 32 bytes)`.
4. Payload: `version (0x01 unbound, 0x02 bound) | uint16 BE len(credID) | credID | salt (32) | nonce (12) | AES-256-GCM(seed) + tag`,
   AAD = (bound only: the `NVPQ2` blob header) || every payload byte before the nonce.
5. Blob: `NVPQ1 | uint16 len | "fido2" | payload`, or the bound `NVPQ2` header
   (`pkg/core/seal/bound.go`, binding = `machine_id` + `pq_fingerprint`) followed by the payload.

## Fields

| Field | Meaning |
|---|---|
| `rp_id` | `nvolt.local` (the RP ID both paths use) |
| `machine_id`, `pq_fingerprint` | the binding (fingerprint of `seed_b64`'s ML-KEM-768 key) |
| `credential_id_b64` | the non-resident credential ID stored in every payload |
| `cred_random_b64` | the fake authenticator's with-UV CredRandom for that credential |
| `seed_b64` | the 64-byte ML-KEM seed every blob opens to |
| `vectors[].sealed_by` | `windows-webauthn-prf` or `libfido2` |
| `vectors[].salt_b64`, `nonce_b64` | the PRF input salt and GCM nonce in the payload |
| `vectors[].hmac_secret_salt_b64`, `hmac_secret_output_b64` | steps 2 and 1 |
| `vectors[].blob_b64` | the sealed blob as stored in `~/.nvolt/pq/<id>.sealed` / `pq.sealed_seed` |

What the vectors cannot prove: that the real webauthn.dll and a real YubiKey
behave as emulated (PRF transform, UV state). That is the manual check in
`docs/superpowers/notes/rc2-full-test.md` (seal on Windows, open on the Mac, and
the reverse).
