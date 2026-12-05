//go:build windows

package keyprovider

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

// webauthn.dll binding for the fido2 sealer. Struct mirrors follow
// webauthn.h at microsoft/webauthn@0ef86c2fe31e5b0608cc4fce4820935bd644cabb
// (API version 9); only the fields up to the struct version we send (or the
// output version we read) are declared. Go's natural alignment equals the
// C layout on windows/amd64 and windows/arm64 (seal_fido2_windows_test.go
// pins the offsets). Rationale and the live checks still owed are in
// docs/superpowers/notes/2026-12-C-webauthn-notes.md.

var (
	modWebAuthn                      = windows.NewLazySystemDLL("webauthn.dll")
	procWebAuthNGetApiVersionNumber  = modWebAuthn.NewProc("WebAuthNGetApiVersionNumber")
	procWebAuthNMakeCredential       = modWebAuthn.NewProc("WebAuthNAuthenticatorMakeCredential")
	procWebAuthNGetAssertion         = modWebAuthn.NewProc("WebAuthNAuthenticatorGetAssertion")
	procWebAuthNFreeCredentialAttest = modWebAuthn.NewProc("WebAuthNFreeCredentialAttestation")
	procWebAuthNFreeAssertion        = modWebAuthn.NewProc("WebAuthNFreeAssertion")
	procGetConsoleWindow             = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleWindow")
)

const (
	webauthnRPEntityVersion      = 1
	webauthnUserEntityVersion    = 1
	webauthnClientDataVersion    = 1
	webauthnCoseParamVersion     = 1
	webauthnCredentialVersion    = 1
	webauthnMakeCredOptsVersion  = 4 // through bPreferResidentKey; webauthn.dll API >= 3
	webauthnGetAssertOptsVersion = 6 // adds pHmacSecretSaltValues; webauthn.dll API >= 4
	webauthnAssertionHmacVersion = 3 // WEBAUTHN_ASSERTION_VERSION_3 adds pHmacSecret
	webauthnCoseES256            = -7
	webauthnAttachCrossPlatform  = 2 // security key, not Windows Hello
	webauthnUVRequired           = 1
	webauthnAttestationNone      = 1
	webauthnTimeoutMillis        = 120000
	// WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG (0x00100000, raw
	// hmac-secret salts) is deliberately NOT set: PRF mode, see Derive.
)

// HRESULTs webauthn.dll returns (webauthn.h WebAuthNGetErrorName table).
const (
	hrNTENotFound              = uint32(windows.NTE_NOT_FOUND)
	hrNTEExists                = uint32(windows.NTE_EXISTS)
	hrNTEInvalidParam          = uint32(windows.NTE_INVALID_PARAMETER)
	hrNTENotSupported          = uint32(windows.NTE_NOT_SUPPORTED)
	hrNTEDeviceNotFound        = uint32(windows.NTE_DEVICE_NOT_FOUND)
	hrNTEUserCancelled         = uint32(windows.NTE_USER_CANCELLED)
	hrNTEKeysetFull            = uint32(windows.NTE_TOKEN_KEYSET_STORAGE_FULL)
	hrCancelled         uint32 = 0x800704C7 // HRESULT_FROM_WIN32(ERROR_CANCELLED)
	hrTimeout           uint32 = 0x800705B4 // HRESULT_FROM_WIN32(ERROR_TIMEOUT)
	hrWin32NotSupported uint32 = 0x80070032 // HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)
)

type webauthnRPEntityInformation struct {
	dwVersion uint32
	pwszId    *uint16
	pwszName  *uint16
	pwszIcon  *uint16
}

type webauthnUserEntityInformation struct {
	dwVersion       uint32
	cbId            uint32
	pbId            *byte
	pwszName        *uint16
	pwszIcon        *uint16
	pwszDisplayName *uint16
}

type webauthnClientData struct {
	dwVersion        uint32
	cbClientDataJSON uint32
	pbClientDataJSON *byte
	pwszHashAlgId    *uint16
}

type webauthnCoseCredentialParameter struct {
	dwVersion          uint32
	pwszCredentialType *uint16
	lAlg               int32
}

type webauthnCoseCredentialParameters struct {
	cCredentialParameters uint32
	pCredentialParameters *webauthnCoseCredentialParameter
}

type webauthnCredential struct {
	dwVersion          uint32
	cbId               uint32
	pbId               *byte
	pwszCredentialType *uint16
}

type webauthnCredentials struct {
	cCredentials uint32
	pCredentials *webauthnCredential
}

type webauthnExtension struct {
	pwszExtensionIdentifier *uint16
	cbExtension             uint32
	pvExtension             unsafe.Pointer
}

type webauthnExtensions struct {
	cExtensions uint32
	pExtensions *webauthnExtension
}

// webauthnMakeCredentialOptions: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS
// through VERSION_4.
type webauthnMakeCredentialOptions struct {
	dwVersion                         uint32
	dwTimeoutMilliseconds             uint32
	CredentialList                    webauthnCredentials
	Extensions                        webauthnExtensions
	dwAuthenticatorAttachment         uint32
	bRequireResidentKey               int32
	dwUserVerificationRequirement     uint32
	dwAttestationConveyancePreference uint32
	dwFlags                           uint32
	pCancellationId                   unsafe.Pointer // v2
	pExcludeCredentialList            unsafe.Pointer // v3
	dwEnterpriseAttestation           uint32         // v4
	dwLargeBlobSupport                uint32
	bPreferResidentKey                int32
}

// webauthnGetAssertionOptions: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS
// through VERSION_6.
type webauthnGetAssertionOptions struct {
	dwVersion                     uint32
	dwTimeoutMilliseconds         uint32
	CredentialList                webauthnCredentials
	Extensions                    webauthnExtensions
	dwAuthenticatorAttachment     uint32
	dwUserVerificationRequirement uint32
	dwFlags                       uint32
	pwszU2fAppId                  *uint16        // v2
	pbU2fAppId                    *int32         // v2
	pCancellationId               unsafe.Pointer // v3
	pAllowCredentialList          unsafe.Pointer // v4
	dwCredLargeBlobOperation      uint32         // v5
	cbCredLargeBlob               uint32
	pbCredLargeBlob               *byte
	pHmacSecretSaltValues         *webauthnHMACSecretSaltValues // v6
	bBrowserInPrivateMode         int32
}

type webauthnHMACSecretSalt struct {
	cbFirst  uint32
	pbFirst  *byte
	cbSecond uint32
	pbSecond *byte
}

type webauthnHMACSecretSaltValues struct {
	pGlobalHmacSalt             *webauthnHMACSecretSalt
	cCredWithHmacSecretSaltList uint32
	pCredWithHmacSecretSaltList unsafe.Pointer
}

// webauthnCredentialAttestation: WEBAUTHN_CREDENTIAL_ATTESTATION prefix
// through pbCredentialId (present in every version). Output only.
type webauthnCredentialAttestation struct {
	dwVersion               uint32
	pwszFormatType          *uint16
	cbAuthenticatorData     uint32
	pbAuthenticatorData     *byte
	cbAttestation           uint32
	pbAttestation           *byte
	dwAttestationDecodeType uint32
	pvAttestationDecode     unsafe.Pointer
	cbAttestationObject     uint32
	pbAttestationObject     *byte
	cbCredentialId          uint32
	pbCredentialId          *byte
}

// webauthnAssertion: WEBAUTHN_ASSERTION prefix through pHmacSecret
// (VERSION_3). Output only; check dwVersion before reading pHmacSecret.
type webauthnAssertion struct {
	dwVersion             uint32
	cbAuthenticatorData   uint32
	pbAuthenticatorData   *byte
	cbSignature           uint32
	pbSignature           *byte
	Credential            webauthnCredential
	cbUserId              uint32
	pbUserId              *byte
	Extensions            webauthnExtensions // v2
	cbCredLargeBlob       uint32
	pbCredLargeBlob       *byte
	dwCredLargeBlobStatus uint32
	pHmacSecret           *webauthnHMACSecretSalt // v3
}

// webAuthnAPIVersion returns WebAuthNGetApiVersionNumber(); present=false
// when webauthn.dll or the function is missing (Windows 10 before 1903).
func webAuthnAPIVersion() (uint32, bool) {
	if err := procWebAuthNGetApiVersionNumber.Find(); err != nil {
		return 0, false
	}
	r, _, _ := procWebAuthNGetApiVersionNumber.Call()
	return uint32(r), true
}

func webauthnHRError(op string, hr uint32) error {
	switch hr {
	case hrNTENotFound:
		return fmt.Errorf("%s: %w (HRESULT %#x)", op, errFIDO2CredentialMissing, hr)
	case hrNTEUserCancelled, hrCancelled, hrTimeout:
		return fmt.Errorf("%s: cancelled or timed out (HRESULT %#x); if Windows said this security key "+
			"is not recognised, the credential is gone and the sealed seed cannot be opened with this key "+
			"(re-run `pqvolt machine upgrade --force` after another machine re-grants access)", op, hr)
	case hrNTEDeviceNotFound:
		return fmt.Errorf("%s: no security key found; insert the YubiKey and retry (HRESULT %#x)", op, hr)
	case hrNTEInvalidParam:
		return fmt.Errorf("%s: rejected the request (unsupported by this key/Windows, "+
			"or a pqvolt bug) (HRESULT %#x)", op, hr)
	case hrNTENotSupported, hrWin32NotSupported:
		return fmt.Errorf("%s: the security key or Windows does not support this request "+
			"(hmac-secret with PIN) (HRESULT %#x)", op, hr)
	case hrNTEKeysetFull:
		return fmt.Errorf("%s: the security key has no room for another credential (HRESULT %#x)", op, hr)
	case hrNTEExists:
		return fmt.Errorf("%s: credential already exists (HRESULT %#x)", op, hr)
	}
	return fmt.Errorf("%s failed (HRESULT %#x)", op, hr)
}

// webauthnHWND is the parent window for the Windows Security dialog.
func webauthnHWND() uintptr {
	if h := windows.GetForegroundWindow(); h != 0 {
		return uintptr(h)
	}
	if procGetConsoleWindow.Find() == nil {
		h, _, _ := procGetConsoleWindow.Call()
		return h
	}
	return 0
}

func findProcs(ps ...*windows.LazyProc) error {
	for _, p := range ps {
		if err := p.Find(); err != nil {
			return fmt.Errorf("fido2 sealer: webauthn.dll: %w", err)
		}
	}
	return nil
}

// webauthnClientDataFor builds the client data JSON. Nothing verifies the
// signature (the sealer only wants the hmac-secret output), but webauthn.dll
// requires well-formed client data with a SHA-256 hash algorithm.
type webauthnClientDataBuf struct {
	cd   webauthnClientData
	json []byte
	alg  *uint16
}

func newWebauthnClientData(typ string) (*webauthnClientDataBuf, error) {
	ch := make([]byte, 32)
	if _, err := rand.Read(ch); err != nil {
		return nil, err
	}
	b := &webauthnClientDataBuf{
		json: []byte(`{"type":"` + typ + `","challenge":"` + base64.RawURLEncoding.EncodeToString(ch) +
			`","origin":"https://` + fido2RPID + `","crossOrigin":false}`),
		alg: windows.StringToUTF16Ptr("SHA-256"),
	}
	b.cd = webauthnClientData{
		dwVersion:        webauthnClientDataVersion,
		cbClientDataJSON: uint32(len(b.json)),
		pbClientDataJSON: &b.json[0],
		pwszHashAlgId:    b.alg,
	}
	return b, nil
}

// webauthnDevice is the hmacSecretDevice backed by webauthn.dll. Wrap it in
// gatedDevice so the API version is checked first.
type webauthnDevice struct{}

// Create makes a non-resident (non-discoverable) ES256 credential with the
// hmac-secret extension, user verification required, on a cross-platform
// authenticator. Non-resident: it uses no discoverable-credential slot on
// the YubiKey; the credential ID (which wraps the key) is all nvolt keeps.
func (webauthnDevice) Create(rpID, user string) ([]byte, error) {
	realFIDO2Guard("MakeCredential")
	if err := findProcs(procWebAuthNMakeCredential, procWebAuthNFreeCredentialAttest); err != nil {
		return nil, err
	}
	rpID16, err := windows.UTF16PtrFromString(rpID)
	if err != nil {
		return nil, err
	}
	user16, err := windows.UTF16PtrFromString(user)
	if err != nil {
		return nil, err
	}
	rp := &webauthnRPEntityInformation{
		dwVersion: webauthnRPEntityVersion,
		pwszId:    rpID16,
		pwszName:  windows.StringToUTF16Ptr("nvolt"),
	}
	uid := sha256.Sum256([]byte("nvolt/fido2/user|" + user)) // <= 64 bytes (WEBAUTHN_MAX_USER_ID_LENGTH)
	uidBuf := uid[:]
	u := &webauthnUserEntityInformation{
		dwVersion:       webauthnUserEntityVersion,
		cbId:            uint32(len(uidBuf)),
		pbId:            &uidBuf[0],
		pwszName:        user16,
		pwszDisplayName: user16,
	}
	param := &webauthnCoseCredentialParameter{
		dwVersion:          webauthnCoseParamVersion,
		pwszCredentialType: windows.StringToUTF16Ptr("public-key"),
		lAlg:               webauthnCoseES256,
	}
	params := &webauthnCoseCredentialParameters{cCredentialParameters: 1, pCredentialParameters: param}
	cd, err := newWebauthnClientData("webauthn.create")
	if err != nil {
		return nil, err
	}
	hmacOn := new(int32)
	*hmacOn = 1
	ext := &webauthnExtension{
		pwszExtensionIdentifier: windows.StringToUTF16Ptr("hmac-secret"),
		cbExtension:             uint32(unsafe.Sizeof(*hmacOn)),
		pvExtension:             unsafe.Pointer(hmacOn),
	}
	opts := &webauthnMakeCredentialOptions{
		dwVersion:                         webauthnMakeCredOptsVersion,
		dwTimeoutMilliseconds:             webauthnTimeoutMillis,
		Extensions:                        webauthnExtensions{cExtensions: 1, pExtensions: ext},
		dwAuthenticatorAttachment:         webauthnAttachCrossPlatform,
		bRequireResidentKey:               0,
		dwUserVerificationRequirement:     webauthnUVRequired,
		dwAttestationConveyancePreference: webauthnAttestationNone,
		bPreferResidentKey:                0,
	}
	var att *webauthnCredentialAttestation
	r, _, _ := procWebAuthNMakeCredential.Call(
		webauthnHWND(),
		uintptr(unsafe.Pointer(rp)),
		uintptr(unsafe.Pointer(u)),
		uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(&cd.cd)),
		uintptr(unsafe.Pointer(opts)),
		uintptr(unsafe.Pointer(&att)),
	)
	runtime.KeepAlive(rp)
	runtime.KeepAlive(u)
	runtime.KeepAlive(uidBuf)
	runtime.KeepAlive(params)
	runtime.KeepAlive(cd)
	runtime.KeepAlive(ext)
	runtime.KeepAlive(hmacOn)
	runtime.KeepAlive(opts)
	if att != nil {
		defer procWebAuthNFreeCredentialAttest.Call(uintptr(unsafe.Pointer(att)))
	}
	if hr := uint32(r); hr != 0 {
		return nil, webauthnHRError("WebAuthNAuthenticatorMakeCredential", hr)
	}
	if att == nil || att.cbCredentialId == 0 || att.pbCredentialId == nil {
		return nil, errors.New("WebAuthNAuthenticatorMakeCredential returned no credential ID")
	}
	return append([]byte(nil), unsafe.Slice(att.pbCredentialId, att.cbCredentialId)...), nil
}

// Derive runs GetAssertion on credID (allow list of one) with salt as the
// PRF "eval" first value. PRF mode (no WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG):
// webauthn.dll sends hmac-secret salt SHA-256("WebAuthn PRF" || 0x00 || salt),
// deterministic for a given salt. UV is always required, so the
// authenticator always uses its with-UV CredRandom.
func (webauthnDevice) Derive(credID, salt []byte) ([]byte, error) {
	realFIDO2Guard("GetAssertion")
	if err := findProcs(procWebAuthNGetAssertion, procWebAuthNFreeAssertion); err != nil {
		return nil, err
	}
	if len(credID) == 0 || len(salt) == 0 {
		return nil, errors.New("fido2 sealer: empty credential ID or salt")
	}
	rpID16 := windows.StringToUTF16Ptr(fido2RPID)
	id := append([]byte(nil), credID...)
	sl := append([]byte(nil), salt...)
	cred := &webauthnCredential{
		dwVersion:          webauthnCredentialVersion,
		cbId:               uint32(len(id)),
		pbId:               &id[0],
		pwszCredentialType: windows.StringToUTF16Ptr("public-key"),
	}
	hs := &webauthnHMACSecretSalt{cbFirst: uint32(len(sl)), pbFirst: &sl[0]}
	hsv := &webauthnHMACSecretSaltValues{pGlobalHmacSalt: hs}
	cd, err := newWebauthnClientData("webauthn.get")
	if err != nil {
		return nil, err
	}
	opts := &webauthnGetAssertionOptions{
		dwVersion:                     webauthnGetAssertOptsVersion,
		dwTimeoutMilliseconds:         webauthnTimeoutMillis,
		CredentialList:                webauthnCredentials{cCredentials: 1, pCredentials: cred},
		dwAuthenticatorAttachment:     webauthnAttachCrossPlatform,
		dwUserVerificationRequirement: webauthnUVRequired,
		dwFlags:                       0, // PRF mode
		pHmacSecretSaltValues:         hsv,
	}
	var asr *webauthnAssertion
	r, _, _ := procWebAuthNGetAssertion.Call(
		webauthnHWND(),
		uintptr(unsafe.Pointer(rpID16)),
		uintptr(unsafe.Pointer(&cd.cd)),
		uintptr(unsafe.Pointer(opts)),
		uintptr(unsafe.Pointer(&asr)),
	)
	runtime.KeepAlive(rpID16)
	runtime.KeepAlive(id)
	runtime.KeepAlive(sl)
	runtime.KeepAlive(cred)
	runtime.KeepAlive(hs)
	runtime.KeepAlive(hsv)
	runtime.KeepAlive(cd)
	runtime.KeepAlive(opts)
	if asr != nil {
		defer procWebAuthNFreeAssertion.Call(uintptr(unsafe.Pointer(asr)))
	}
	if hr := uint32(r); hr != 0 {
		return nil, webauthnHRError("WebAuthNAuthenticatorGetAssertion", hr)
	}
	if asr == nil {
		return nil, errors.New("WebAuthNAuthenticatorGetAssertion returned no assertion")
	}
	if asr.dwVersion < webauthnAssertionHmacVersion || asr.pHmacSecret == nil ||
		asr.pHmacSecret.pbFirst == nil || asr.pHmacSecret.cbFirst == 0 {
		return nil, fmt.Errorf("security key returned no hmac-secret output (assertion version %d); "+
			"it may not support the FIDO2 hmac-secret extension", asr.dwVersion)
	}
	return append([]byte(nil), unsafe.Slice(asr.pHmacSecret.pbFirst, asr.pHmacSecret.cbFirst)...), nil
}

// NewFIDO2Sealer returns the "fido2" sealer for machineID: AES-256-GCM under
// a key derived from a YubiKey FIDO2 hmac-secret output via webauthn.dll.
// It checks the WebAuthn API version (Review Focus 2) but touches no
// security key; the first Seal creates exactly one credential (RP ID
// nvolt.local, user = machineID).
func NewFIDO2Sealer(machineID string) (seal.Sealer, error) {
	return NewFIDO2SealerWithCredential(machineID, nil)
}

// NewFIDO2SealerWithCredential is NewFIDO2Sealer reusing an existing
// credential ID (from FIDO2CredentialID on the current blob's payload). Use
// it only to re-seal when that blob has just unsealed successfully in the
// same run, so the credential is known to be on the key. `machine upgrade
// --force` recovery must use NewFIDO2Sealer (a fresh non-resident
// credential): after a YubiKey FIDO reset the old credential is gone and
// Seal with it fails. A nil credID behaves as NewFIDO2Sealer.
func NewFIDO2SealerWithCredential(machineID string, credID []byte) (seal.Sealer, error) {
	if err := checkWebAuthnAPIVersion(webAuthnAPIVersion()); err != nil {
		return nil, err
	}
	s, err := newFIDO2Sealer(gatedDevice{dev: webauthnDevice{}, apiVersion: webAuthnAPIVersion}, machineID, credID)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// fido2Available reports whether the fido2 sealer can work here: on Windows
// always (webauthn.dll; its API version is checked when the sealer is built,
// as before rc2 item 29).
func fido2Available() error { return nil }

// fido2AutoReady: --sealer auto may pick fido2 on Windows as before item 29
// (the Windows Security dialog asks for the key and PIN, no terminal needed).
func fido2AutoReady() error { return nil }
