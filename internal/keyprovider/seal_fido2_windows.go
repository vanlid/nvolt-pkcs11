//go:build windows

package keyprovider

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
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

// Security-key-only constants (rc2 UX3-c), from webauthn.h.
const (
	// Options v8 (MAKE_CREDENTIAL and GET_ASSERTION) add cCredentialHints /
	// ppwszCredentialHints; webauthn.dll API >= 8 (WEBAUTHN_API_VERSION_8).
	webauthnHintsOptsVersion    = 8
	webauthnHintsAPIVersion     = 8
	webauthnCredentialExVersion = 1 // WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION
	// WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_3 adds dwUsedTransport (API 1
	// already returns v3; the gate needs API 4).
	webauthnAttestationTransportVersion = 3
	// WEBAUTHN_CTAP_TRANSPORT_*. Only USB and NFC count as a security key:
	// no HYBRID (phone), INTERNAL (Windows Hello), BLE, TEST or SMART_CARD.
	webauthnTransportUSB          = 0x01
	webauthnTransportNFC          = 0x02
	webauthnTransportBLE          = 0x04
	webauthnTransportTest         = 0x08
	webauthnTransportInternal     = 0x10
	webauthnTransportHybrid       = 0x20
	webauthnTransportSmartCard    = 0x40
	webauthnSecurityKeyTransports = webauthnTransportUSB | webauthnTransportNFC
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

// webauthnCredentialEx: WEBAUTHN_CREDENTIAL_EX (version 1).
type webauthnCredentialEx struct {
	dwVersion          uint32
	cbId               uint32
	pbId               *byte
	pwszCredentialType *uint16
	dwTransports       uint32 // 0 = no restriction
}

// webauthnCredentialList: WEBAUTHN_CREDENTIAL_LIST.
type webauthnCredentialList struct {
	cCredentials  uint32
	ppCredentials **webauthnCredentialEx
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
// through VERSION_8.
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
	bBrowserInPrivateMode             int32          // v5
	bEnablePrf                        int32          // v6
	pLinkedDevice                     unsafe.Pointer // v7
	cbJsonExt                         uint32
	pbJsonExt                         *byte
	pPRFGlobalEval                    *webauthnHMACSecretSalt // v8
	cCredentialHints                  uint32
	ppwszCredentialHints              **uint16
	bThirdPartyPayment                int32
}

// webauthnGetAssertionOptions: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS
// through VERSION_8.
type webauthnGetAssertionOptions struct {
	dwVersion                     uint32
	dwTimeoutMilliseconds         uint32
	CredentialList                webauthnCredentials
	Extensions                    webauthnExtensions
	dwAuthenticatorAttachment     uint32
	dwUserVerificationRequirement uint32
	dwFlags                       uint32
	pwszU2fAppId                  *uint16                 // v2
	pbU2fAppId                    *int32                  // v2
	pCancellationId               unsafe.Pointer          // v3
	pAllowCredentialList          *webauthnCredentialList // v4
	dwCredLargeBlobOperation      uint32                  // v5
	cbCredLargeBlob               uint32
	pbCredLargeBlob               *byte
	pHmacSecretSaltValues         *webauthnHMACSecretSaltValues // v6
	bBrowserInPrivateMode         int32
	pLinkedDevice                 unsafe.Pointer // v7
	bAutoFill                     int32
	cbJsonExt                     uint32
	pbJsonExt                     *byte
	cCredentialHints              uint32 // v8
	ppwszCredentialHints          **uint16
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
// through dwUsedTransport (VERSION_3). Output only; check dwVersion before
// reading Extensions (v2) or dwUsedTransport (v3).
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
	Extensions              webauthnExtensions // v2
	dwUsedTransport         uint32             // v3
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

// Security-key-only call options (rc2 UX3-c): the Windows Security dialog
// must offer only a USB/NFC security key, never "iPhone, iPad or Android
// device" (hybrid) or Windows Hello. CROSS_PLATFORM attachment alone does
// not do that (cross-platform includes hybrid), so:
//   - GetAssertion names the credential in pAllowCredentialList (options v4+)
//     as a WEBAUTHN_CREDENTIAL_EX with dwTransports = USB|NFC;
//   - both calls pass the "security-key" hint when webauthn.dll is API 8+
//     (options v8); older DLLs get the v4/v6 options as before;
//   - MakeCredential refuses a credential whose dwUsedTransport is not USB
//     or NFC (fail closed: no key is derived, nothing is sealed).
// These builders take no windows-package values, so the tests can check
// every field without webauthn.dll.

// webauthnMakeCredOptionsFor returns the MakeCredential options for a
// webauthn.dll reporting API version api. hints (UTF-16 strings, normally
// just WEBAUTHN_CREDENTIAL_HINT_SECURITY_KEY) is sent only on API 8+.
func webauthnMakeCredOptionsFor(api uint32, ext *webauthnExtension, hints []*uint16) *webauthnMakeCredentialOptions {
	opts := &webauthnMakeCredentialOptions{
		dwVersion:                         webauthnMakeCredOptsVersion,
		dwTimeoutMilliseconds:             webauthnTimeoutMillis,
		Extensions:                        webauthnExtensions{cExtensions: 1, pExtensions: ext},
		dwAuthenticatorAttachment:         webauthnAttachCrossPlatform,
		bRequireResidentKey:               0,
		dwUserVerificationRequirement:     webauthnUVRequired,
		dwAttestationConveyancePreference: webauthnAttestationNone,
		bPreferResidentKey:                0,
		// bEnablePrf (v6) stays FALSE: hmac-secret is enabled through the
		// extension exactly as with the v4 options.
	}
	if api >= webauthnHintsAPIVersion && len(hints) > 0 {
		opts.dwVersion = webauthnHintsOptsVersion
		opts.cCredentialHints = uint32(len(hints))
		opts.ppwszCredentialHints = &hints[0]
	}
	return opts
}

// webauthnAllowListFor is a one-entry WEBAUTHN_CREDENTIAL_LIST naming id,
// restricted to the USB and NFC transports.
func webauthnAllowListFor(id []byte, credType *uint16) *webauthnCredentialList {
	ex := []*webauthnCredentialEx{{
		dwVersion:          webauthnCredentialExVersion,
		cbId:               uint32(len(id)),
		pbId:               &id[0],
		pwszCredentialType: credType,
		dwTransports:       webauthnSecurityKeyTransports,
	}}
	return &webauthnCredentialList{cCredentials: 1, ppCredentials: &ex[0]}
}

// webauthnGetAssertOptionsFor returns the GetAssertion options for API
// version api: the allow list goes in pAllowCredentialList (the v1
// CredentialList stays empty; webauthn.h: "If present, CredentialList will
// be ignored"), the PRF salt in pHmacSecretSaltValues (dwFlags 0, PRF mode,
// unchanged), and the hints on API 8+.
func webauthnGetAssertOptionsFor(api uint32, allow *webauthnCredentialList, hsv *webauthnHMACSecretSaltValues,
	hints []*uint16) *webauthnGetAssertionOptions {
	opts := &webauthnGetAssertionOptions{
		dwVersion:                     webauthnGetAssertOptsVersion,
		dwTimeoutMilliseconds:         webauthnTimeoutMillis,
		dwAuthenticatorAttachment:     webauthnAttachCrossPlatform,
		dwUserVerificationRequirement: webauthnUVRequired,
		dwFlags:                       0, // PRF mode
		pAllowCredentialList:          allow,
		pHmacSecretSaltValues:         hsv,
	}
	if api >= webauthnHintsAPIVersion && len(hints) > 0 {
		opts.dwVersion = webauthnHintsOptsVersion
		opts.cCredentialHints = uint32(len(hints))
		opts.ppwszCredentialHints = &hints[0]
	}
	return opts
}

// checkWebauthnUsedTransport fails closed unless MakeCredential reports the
// USB or NFC transport (a security key).
func checkWebauthnUsedTransport(att *webauthnCredentialAttestation) error {
	if att.dwVersion < webauthnAttestationTransportVersion {
		return fmt.Errorf("webauthn.dll did not report how the credential was created (attestation version %d); "+
			"seal needs a USB/NFC security key", att.dwVersion)
	}
	t := att.dwUsedTransport
	if t&webauthnSecurityKeyTransports != 0 && t&^uint32(webauthnSecurityKeyTransports) == 0 {
		return nil
	}
	return fmt.Errorf("the credential was created on a phone/platform authenticator, not a security key "+
		"(transport %s); seal needs a USB/NFC security key", webauthnTransportName(t))
}

func webauthnTransportName(t uint32) string {
	switch t {
	case webauthnTransportHybrid:
		return "hybrid (phone)"
	case webauthnTransportInternal:
		return "internal (Windows Hello)"
	case webauthnTransportBLE:
		return "BLE"
	case webauthnTransportTest:
		return "test"
	case webauthnTransportSmartCard:
		return "smart card"
	}
	return fmt.Sprintf("%#x", t)
}

// webauthnSecurityKeyHints is { WEBAUTHN_CREDENTIAL_HINT_SECURITY_KEY }.
func webauthnSecurityKeyHints() []*uint16 {
	return []*uint16{windows.StringToUTF16Ptr("security-key")}
}

// webauthnDevice is the hmacSecretDevice backed by webauthn.dll. Wrap it in
// gatedDevice so the API version is checked first. Use it by pointer: it
// keeps the last self-checked Derive result (see Derive).
type webauthnDevice struct {
	mu   sync.Mutex
	last webauthnDerived
}

// webauthnDerived is one hmac-secret output that the security key returned
// twice in the same GetAssertion (first and second salt equal), with the
// credential and salt it belongs to. Each Windows WebAuthn call is one
// Windows Security dialog (touch + PIN); with this, a Seal followed by the
// round-trip Unseal of the blob just sealed (machine upgrade) is one
// GetAssertion dialog instead of two (rc2 UX3 item 2). A fresh Seal always
// uses a new random salt, so it never hits this.
type webauthnDerived struct{ credID, salt, out []byte }

// lookup returns a copy of the output for credID/salt, or nil.
func (c *webauthnDerived) lookup(credID, salt []byte) []byte {
	if c.out == nil || !bytes.Equal(c.credID, credID) || !bytes.Equal(c.salt, salt) {
		return nil
	}
	return append([]byte(nil), c.out...)
}

func (c *webauthnDerived) store(credID, salt, out []byte) {
	clear(c.out)
	c.credID = append([]byte(nil), credID...)
	c.salt = append([]byte(nil), salt...)
	c.out = append([]byte(nil), out...)
}

// checkWebauthnSecondOutput compares the outputs for the first and second
// PRF eval, which Derive sets to the same salt. verified=false (no error)
// when Windows returned no second output: the result is then not cached and
// a later Derive asks the key again, as before.
func checkWebauthnSecondOutput(first, second []byte) (verified bool, err error) {
	if len(second) == 0 {
		return false, nil
	}
	if !bytes.Equal(first, second) {
		return false, errors.New("security key returned two different hmac-secret outputs for the same salt; " +
			"not using it to seal")
	}
	return true, nil
}

// Create makes a non-resident (non-discoverable) ES256 credential with the
// hmac-secret extension, user verification required, on a cross-platform
// authenticator, and refuses it unless it was made over USB or NFC (a
// security key, not a phone or Windows Hello). Non-resident: it uses no
// discoverable-credential slot on the YubiKey; the credential ID (which
// wraps the key) is all nvolt keeps.
func (*webauthnDevice) Create(rpID, user string) ([]byte, error) {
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
	api, _ := webAuthnAPIVersion()
	hints := webauthnSecurityKeyHints()
	opts := webauthnMakeCredOptionsFor(api, ext, hints)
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
	runtime.KeepAlive(hints)
	runtime.KeepAlive(opts)
	if att != nil {
		defer procWebAuthNFreeCredentialAttest.Call(uintptr(unsafe.Pointer(att)))
	}
	if hr := uint32(r); hr != 0 {
		return nil, webauthnHRError("WebAuthNAuthenticatorMakeCredential", hr)
	}
	if att == nil {
		return nil, errors.New("WebAuthNAuthenticatorMakeCredential returned no attestation")
	}
	if err := checkWebauthnUsedTransport(att); err != nil {
		return nil, err
	}
	if att.cbCredentialId == 0 || att.pbCredentialId == nil {
		return nil, errors.New("WebAuthNAuthenticatorMakeCredential returned no credential ID")
	}
	return append([]byte(nil), unsafe.Slice(att.pbCredentialId, att.cbCredentialId)...), nil
}

// Derive runs GetAssertion on credID (allow list of one, USB/NFC) with salt as the
// PRF "eval" first value. PRF mode (no WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG):
// webauthn.dll sends hmac-secret salt SHA-256("WebAuthn PRF" || 0x00 || salt),
// deterministic for a given salt. UV is always required, so the
// authenticator always uses its with-UV CredRandom.
//
// The salt is sent as both the first and the second value (hmac-secret
// allows two salts per assertion). The first output is the key material,
// byte-identical to a one-salt request (libfido2 sends only the first); the
// second must equal it, which checks determinism inside this one dialog.
// The checked output is kept for credID/salt, so the round-trip Unseal that
// follows a Seal (machine upgrade) needs no second dialog.
func (d *webauthnDevice) Derive(credID, salt []byte) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if out := d.last.lookup(credID, salt); out != nil {
		return out, nil
	}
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
	allow := webauthnAllowListFor(id, windows.StringToUTF16Ptr("public-key"))
	sl2 := append([]byte(nil), salt...)
	hs := &webauthnHMACSecretSalt{cbFirst: uint32(len(sl)), pbFirst: &sl[0], cbSecond: uint32(len(sl2)), pbSecond: &sl2[0]}
	hsv := &webauthnHMACSecretSaltValues{pGlobalHmacSalt: hs}
	cd, err := newWebauthnClientData("webauthn.get")
	if err != nil {
		return nil, err
	}
	api, _ := webAuthnAPIVersion()
	hints := webauthnSecurityKeyHints()
	opts := webauthnGetAssertOptionsFor(api, allow, hsv, hints)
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
	runtime.KeepAlive(sl2)
	runtime.KeepAlive(allow)
	runtime.KeepAlive(hints)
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
	out := append([]byte(nil), unsafe.Slice(asr.pHmacSecret.pbFirst, asr.pHmacSecret.cbFirst)...)
	var second []byte
	if asr.pHmacSecret.pbSecond != nil && asr.pHmacSecret.cbSecond != 0 {
		second = append([]byte(nil), unsafe.Slice(asr.pHmacSecret.pbSecond, asr.pHmacSecret.cbSecond)...)
		defer clear(second)
	}
	verified, err := checkWebauthnSecondOutput(out, second)
	if err != nil {
		clear(out)
		return nil, err
	}
	if verified {
		d.last.store(credID, salt, out)
	}
	return out, nil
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
//
// rc1 C4: with NVOLT_FIDO2_DIRECT=1 in an elevated process it is the direct
// libfido2 sealer instead (same credentials, pqvolt asks the FIDO2 PIN); the
// opt-in without elevation, or any other value, is refused.
func NewFIDO2SealerWithCredential(machineID string, credID []byte) (seal.Sealer, error) {
	path, err := windowsFIDO2PathHere()
	if err != nil {
		return nil, err
	}
	if path == fido2PathLibfido2 {
		return newLibfido2Sealer(machineID, credID)
	}
	if err := checkWebAuthnAPIVersion(webAuthnAPIVersion()); err != nil {
		return nil, err
	}
	s, err := newFIDO2Sealer(gatedDevice{dev: &webauthnDevice{}, apiVersion: webAuthnAPIVersion}, machineID, credID)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// windowsFIDO2PathHere applies the C4 policy (seal_fido2_winpolicy.go) to
// this process: NVOLT_FIDO2_DIRECT and, only when that is set, the process
// token's elevation.
func windowsFIDO2PathHere() (fido2WinPath, error) {
	return windowsFIDO2Path(os.Getenv(fido2DirectEnv), func() bool {
		return windows.GetCurrentProcessToken().IsElevated()
	})
}

// fido2Available reports whether the fido2 sealer can work here: on the
// default webauthn.dll path always (its API version is checked when the
// sealer is built, as before rc2 item 29); on the opt-in direct path when
// libfido2 loads; a refused NVOLT_FIDO2_DIRECT setting is the error.
func fido2Available() error {
	path, err := windowsFIDO2PathHere()
	if err != nil {
		return err
	}
	if path == fido2PathLibfido2 {
		return libfido2Available()
	}
	return nil
}

// fido2AutoReady: on the webauthn.dll path --sealer auto may pick fido2 as
// before item 29 (the Windows Security dialog asks for the key and PIN, no
// terminal needed); on the direct path the libfido2 rules apply (terminal,
// exactly one key with a PIN).
func fido2AutoReady() error {
	path, err := windowsFIDO2PathHere()
	if err != nil {
		return err
	}
	if path == fido2PathLibfido2 {
		return libfido2AutoReady()
	}
	return nil
}

// FIDO2PINAskedByWindows reports whether Windows, not pqvolt, asks for the
// FIDO2 PIN (so the shared PIV/FIDO2 PIN setting cannot apply): true on the
// default webauthn.dll path and when NVOLT_FIDO2_DIRECT is refused; false on
// the opt-in direct libfido2 path, where pqvolt asks for it.
func FIDO2PINAskedByWindows() bool {
	path, err := windowsFIDO2PathHere()
	return err != nil || path != fido2PathLibfido2
}
