# webauthn.dll spike for the `fido2` sealer (plan C, Task 2)

Done without a Windows machine. Everything below comes from reading the header;
the live check (checklist-c.md item 2) has to confirm it.

## Source

- `webauthn.h` from https://github.com/microsoft/webauthn, commit
  `0ef86c2fe31e5b0608cc4fce4820935bd644cabb` (2025-09-11, "Update WebAuthn API Version
  to WEBAUTHN_API_VERSION_9"):
  https://raw.githubusercontent.com/microsoft/webauthn/0ef86c2fe31e5b0608cc4fce4820935bd644cabb/webauthn.h
- Binding: `internal/keyprovider/seal_fido2_windows.go`. Layout pins:
  `seal_fido2_windows_test.go`.

## What the code relies on

| Item | Header fact | Why |
|---|---|---|
| API gate `>= 4` | `WEBAUTHN_API_VERSION_4` raises GET_ASSERTION_OPTIONS to v6 and WEBAUTHN_ASSERTION to v3 | v6 adds `pHmacSecretSaltValues` (the salt input) and assertion v3 adds `pHmacSecret` (the output). Below 4 there is no way to get the hmac-secret output, so nvolt refuses before it creates a credential (Review Focus 2). A missing `WebAuthNGetApiVersionNumber` or `webauthn.dll` (Windows 10 before 1903) counts as "too old". |
| MakeCredential options **v4** | fields through `bPreferResidentKey` (needs API >= 3) | v4 is enough. hmac-secret is turned on with the `L"hmac-secret"` extension (input: `BOOL TRUE`, `cbExtension = sizeof(BOOL)`), which has existed since API v1. `bEnablePrf` (options v6, API >= 6) is not used, so the gate can stay at 4. |
| GetAssertion options **v6** | adds `pHmacSecretSaltValues`, `bBrowserInPrivateMode` | Salt goes in `pHmacSecretSaltValues->pGlobalHmacSalt->pbFirst` (32 bytes), with an allow list of exactly one credential in `CredentialList` (the v1 `WEBAUTHN_CREDENTIALS`). |
| Assertion v3 `pHmacSecret` | `PWEBAUTHN_HMAC_SECRET_SALT` | The output is read from `pHmacSecret->pbFirst`, but only when the returned `dwVersion >= 3` and the pointer is non-NULL. Otherwise the error is "security key returned no hmac-secret output". |
| Attestation prefix | `cbCredentialId`/`pbCredentialId` (v1 fields) | This is the only output read from MakeCredential. Extension outputs and `bPrfEnabled` are not parsed: a key without hmac-secret fails at the Derive step that follows. |
| Attachment | `WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM = 2` | A security key, not Windows Hello. |
| UV | `WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED = 1` | Asks for the PIN. It is also needed for determinism: CTAP 2.1 hmac-secret keeps separate CredRandoms for with-UV and without-UV, so UV is always on. |
| Resident key | `bRequireResidentKey = FALSE`, `bPreferResidentKey = FALSE` | The credential is **non-discoverable**, so it uses none of the YubiKey's discoverable-credential slots. Nothing in the header says hmac-secret/PRF needs a resident key. |
| Attestation | `..._CONVEYANCE_PREFERENCE_NONE = 1` | Not needed. |
| Algorithm | ES256 (`-7`), `L"public-key"` | Every YubiKey 5 supports it. |
| Free | `WebAuthNFreeCredentialAttestation`, `WebAuthNFreeAssertion` | Called (deferred) whenever an output pointer comes back non-NULL. |
| HWND | `GetForegroundWindow()`, falling back to `GetConsoleWindow()` | Parent of the Windows Security dialog. |
| DLL load | `windows.NewLazySystemDLL` | Loads from System32 only, so no DLL planting. Every proc is checked with `Find()` before `Call()`, so nothing panics. |

Struct layout on windows/amd64 and windows/arm64 uses natural alignment: DWORD, BOOL and LONG
are 4 bytes, pointers 8, and every struct has an explicit `dwVersion`. Offsets were
computed by hand and pinned in `TestWebAuthnStructLayout` (windows only). The same struct
definitions were also run under that test on darwin/arm64 and darwin/amd64, which share
the 64-bit natural-alignment rules, and passed. Key sizes: MakeCredential options v4 = 96 B,
GetAssertion options v6 = 120 B (`pHmacSecretSaltValues` at 104), assertion prefix with
`pHmacSecret` at 112.

## Raw hmac-secret vs PRF: PRF mode chosen

`webauthn.h`: salts are "by default converted into RAW Hmac-Secret values as per PRF
extension: SHA-256(UTF8Encode("WebAuthn PRF") || 0x00 || Value)". If
`WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG` (0x00100000) is set in the GetAssertion
`dwFlags`, the salts are passed through raw instead.

nvolt uses **PRF mode** (the flag is not set):
- It is deterministic: the same credential and salt give the same 32 bytes on every call,
  which is all the sealer needs.
- It is the path browsers use. Raw-salt mode may be restricted to privileged callers, and
  the spec requires that no admin rights are needed. The header does not settle this either
  way, so PRF mode avoids the question.
- Consequence for libfido2 (macOS/Linux, rc2 item 29, `seal_fido2_ctap.go`): it sends
  `SHA-256("WebAuthn PRF" || 0x00 || salt)` as the hmac-secret salt to reproduce the same
  output. A raw salt gives a different key and the blob will not open. Fixed cross vectors:
  `testdata/fido2/cross-v1.json`.

## Credential lifecycle

- `NewFIDO2Sealer` creates exactly one non-discoverable credential on its first Seal (no slot
  used on the key; the credential ID lives only in the sealed payload).
- `NewFIDO2SealerWithCredential` + `FIDO2CredentialID` reuse a credential ID read from an
  existing payload. They are only for re-sealing when that same blob has just unsealed
  successfully in the same run (the credential is proven present).
- `nvolt machine upgrade --force` recovery (e.g. after a YubiKey FIDO reset) must use
  `NewFIDO2Sealer` and get a fresh credential. If a caller does pass a credential the key no
  longer holds, Seal fails with an error saying to seal with a fresh credential; it never falls
  back to creating one silently.

## Error mapping (HRESULT)

- `NTE_NOT_FOUND` (0x80090011) means the credential is missing (`errFIDO2CredentialMissing`).
  Unseal reports this as "sealed seed is unrecoverable; re-run
  `nvolt machine upgrade --force` after another machine re-grants access".
- `NTE_USER_CANCELLED`, `ERROR_CANCELLED` and `ERROR_TIMEOUT` mean cancelled or timed out.
  These are **not** classified as unrecoverable, but the message says that if Windows called
  the key unrecognised, the credential is gone.
- `NTE_DEVICE_NOT_FOUND` means no key is inserted. `NTE_INVALID_PARAMETER` reads "rejected
  the request (unsupported by this key/Windows, or an nvolt bug)". `NTE_NOT_SUPPORTED` and
  `ERROR_NOT_SUPPORTED` mean unsupported. All other values give a generic error with the hex
  HRESULT.

## Expected on the PC

Windows 11 26H2 build 26300, webauthn.dll 10.0.26100.x. The API version should be
**>= 7, most likely 9** (version 9 is the header's current version as of Sept 2025). The gate
needs only 4. The mapping "API 4 = Windows 11 22H2, build 22621" in the gate error comes
from memory, not from the header (the header gives no build numbers). It errs on the side
of asking for a newer Windows, and the live check does not depend on it.

## Risks

1. **Missing credential may show up as "cancelled", not `NTE_NOT_FOUND`.** With an allow list
   naming a credential the key does not hold, Windows may show "this security key isn't
   recognised" and return a cancellation once the user closes the dialog. The cancel message
   covers this, but the live negative check should record which HRESULT appears.
2. The RP ID `nvolt.local` is not a registrable domain. webauthn.dll does not check origins for
   desktop callers (browsers do that themselves), but this needs confirming. The client data
   origin is `https://nvolt.local`.
3. hmac-secret might be enabled on MakeCredential through the extension yet return no output in
   GetAssertion unless `bEnablePrf` was set on new Windows builds. Mitigation if it happens:
   build MakeCredential options v6 with `bEnablePrf = TRUE` when the API version is >= 6.
4. Struct offsets were checked off-target only (see above). The layout test compiles for
   windows/amd64 and windows/arm64 but has never run on Windows.
5. Seal takes two touch+PIN rounds (MakeCredential, then GetAssertion to get the key).
   Unseal takes one. Windows may cache the PIN within a session.

## What the live check must confirm

- `nvolt` reports or accepts the API version (no gate error) on build 26300.
- Seal: one MakeCredential prompt (touch + PIN), then one GetAssertion prompt.
- Unseal works across processes, which proves PRF-mode determinism.
- No new discoverable credential (`ykman fido credentials list` unchanged) and the PIV 9D
  certificate is unchanged.
- Optional: the HRESULT and message for a reset key or a different key (risk 1).
