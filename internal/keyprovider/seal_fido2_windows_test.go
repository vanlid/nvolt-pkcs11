//go:build windows && (amd64 || arm64)

package keyprovider

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestWebAuthnStructLayout pins the Go mirrors of webauthn.h structs to the
// C layout on 64-bit Windows (natural alignment: DWORD/BOOL/LONG 4, pointers
// 8). Offsets were computed by hand from webauthn.h at
// microsoft/webauthn@0ef86c2 (API version 9); see
// docs/superpowers/notes/2026-12-C-webauthn-notes.md.
func TestWebAuthnStructLayout(t *testing.T) {
	type check struct {
		name      string
		got, want uintptr
	}
	var (
		rp   webauthnRPEntityInformation
		user webauthnUserEntityInformation
		cd   webauthnClientData
		cp   webauthnCoseCredentialParameter
		cps  webauthnCoseCredentialParameters
		cr   webauthnCredential
		crs  webauthnCredentials
		crx  webauthnCredentialEx
		crl  webauthnCredentialList
		ext  webauthnExtension
		exts webauthnExtensions
		mco  webauthnMakeCredentialOptions
		gao  webauthnGetAssertionOptions
		hs   webauthnHMACSecretSalt
		hsv  webauthnHMACSecretSaltValues
		att  webauthnCredentialAttestation
		asr  webauthnAssertion
	)
	for _, c := range []check{
		{"RP size", unsafe.Sizeof(rp), 32},
		{"RP.pwszId", unsafe.Offsetof(rp.pwszId), 8},
		{"RP.pwszIcon", unsafe.Offsetof(rp.pwszIcon), 24},

		{"User size", unsafe.Sizeof(user), 40},
		{"User.cbId", unsafe.Offsetof(user.cbId), 4},
		{"User.pbId", unsafe.Offsetof(user.pbId), 8},
		{"User.pwszName", unsafe.Offsetof(user.pwszName), 16},
		{"User.pwszDisplayName", unsafe.Offsetof(user.pwszDisplayName), 32},

		{"ClientData size", unsafe.Sizeof(cd), 24},
		{"ClientData.pbClientDataJSON", unsafe.Offsetof(cd.pbClientDataJSON), 8},
		{"ClientData.pwszHashAlgId", unsafe.Offsetof(cd.pwszHashAlgId), 16},

		{"CoseParam size", unsafe.Sizeof(cp), 24},
		{"CoseParam.pwszCredentialType", unsafe.Offsetof(cp.pwszCredentialType), 8},
		{"CoseParam.lAlg", unsafe.Offsetof(cp.lAlg), 16},
		{"CoseParams size", unsafe.Sizeof(cps), 16},
		{"CoseParams.pCredentialParameters", unsafe.Offsetof(cps.pCredentialParameters), 8},

		{"Credential size", unsafe.Sizeof(cr), 24},
		{"Credential.pbId", unsafe.Offsetof(cr.pbId), 8},
		{"Credential.pwszCredentialType", unsafe.Offsetof(cr.pwszCredentialType), 16},
		{"Credentials size", unsafe.Sizeof(crs), 16},
		{"Credentials.pCredentials", unsafe.Offsetof(crs.pCredentials), 8},
		{"CredentialEx.pbId", unsafe.Offsetof(crx.pbId), 8},
		{"CredentialEx.pwszCredentialType", unsafe.Offsetof(crx.pwszCredentialType), 16},
		{"CredentialEx.dwTransports", unsafe.Offsetof(crx.dwTransports), 24},
		{"CredentialEx size", unsafe.Sizeof(crx), 32},
		{"CredentialList.ppCredentials", unsafe.Offsetof(crl.ppCredentials), 8},
		{"CredentialList size", unsafe.Sizeof(crl), 16},

		{"Extension size", unsafe.Sizeof(ext), 24},
		{"Extension.cbExtension", unsafe.Offsetof(ext.cbExtension), 8},
		{"Extension.pvExtension", unsafe.Offsetof(ext.pvExtension), 16},
		{"Extensions size", unsafe.Sizeof(exts), 16},

		// MAKE_CREDENTIAL_OPTIONS, fields through VERSION_8.
		{"MCO.CredentialList", unsafe.Offsetof(mco.CredentialList), 8},
		{"MCO.Extensions", unsafe.Offsetof(mco.Extensions), 24},
		{"MCO.dwAuthenticatorAttachment", unsafe.Offsetof(mco.dwAuthenticatorAttachment), 40},
		{"MCO.bRequireResidentKey", unsafe.Offsetof(mco.bRequireResidentKey), 44},
		{"MCO.dwUserVerificationRequirement", unsafe.Offsetof(mco.dwUserVerificationRequirement), 48},
		{"MCO.dwAttestationConveyancePreference", unsafe.Offsetof(mco.dwAttestationConveyancePreference), 52},
		{"MCO.dwFlags", unsafe.Offsetof(mco.dwFlags), 56},
		{"MCO.pCancellationId", unsafe.Offsetof(mco.pCancellationId), 64},
		{"MCO.pExcludeCredentialList", unsafe.Offsetof(mco.pExcludeCredentialList), 72},
		{"MCO.dwEnterpriseAttestation", unsafe.Offsetof(mco.dwEnterpriseAttestation), 80},
		{"MCO.dwLargeBlobSupport", unsafe.Offsetof(mco.dwLargeBlobSupport), 84},
		{"MCO.bPreferResidentKey", unsafe.Offsetof(mco.bPreferResidentKey), 88},
		{"MCO.bBrowserInPrivateMode", unsafe.Offsetof(mco.bBrowserInPrivateMode), 92},
		{"MCO.bEnablePrf", unsafe.Offsetof(mco.bEnablePrf), 96},
		{"MCO.pLinkedDevice", unsafe.Offsetof(mco.pLinkedDevice), 104},
		{"MCO.cbJsonExt", unsafe.Offsetof(mco.cbJsonExt), 112},
		{"MCO.pbJsonExt", unsafe.Offsetof(mco.pbJsonExt), 120},
		{"MCO.pPRFGlobalEval", unsafe.Offsetof(mco.pPRFGlobalEval), 128},
		{"MCO.cCredentialHints", unsafe.Offsetof(mco.cCredentialHints), 136},
		{"MCO.ppwszCredentialHints", unsafe.Offsetof(mco.ppwszCredentialHints), 144},
		{"MCO.bThirdPartyPayment", unsafe.Offsetof(mco.bThirdPartyPayment), 152},
		{"MCO size", unsafe.Sizeof(mco), 160},

		// GET_ASSERTION_OPTIONS, fields through VERSION_8.
		{"GAO.CredentialList", unsafe.Offsetof(gao.CredentialList), 8},
		{"GAO.Extensions", unsafe.Offsetof(gao.Extensions), 24},
		{"GAO.dwAuthenticatorAttachment", unsafe.Offsetof(gao.dwAuthenticatorAttachment), 40},
		{"GAO.dwUserVerificationRequirement", unsafe.Offsetof(gao.dwUserVerificationRequirement), 44},
		{"GAO.dwFlags", unsafe.Offsetof(gao.dwFlags), 48},
		{"GAO.pwszU2fAppId", unsafe.Offsetof(gao.pwszU2fAppId), 56},
		{"GAO.pbU2fAppId", unsafe.Offsetof(gao.pbU2fAppId), 64},
		{"GAO.pCancellationId", unsafe.Offsetof(gao.pCancellationId), 72},
		{"GAO.pAllowCredentialList", unsafe.Offsetof(gao.pAllowCredentialList), 80},
		{"GAO.dwCredLargeBlobOperation", unsafe.Offsetof(gao.dwCredLargeBlobOperation), 88},
		{"GAO.cbCredLargeBlob", unsafe.Offsetof(gao.cbCredLargeBlob), 92},
		{"GAO.pbCredLargeBlob", unsafe.Offsetof(gao.pbCredLargeBlob), 96},
		{"GAO.pHmacSecretSaltValues", unsafe.Offsetof(gao.pHmacSecretSaltValues), 104},
		{"GAO.bBrowserInPrivateMode", unsafe.Offsetof(gao.bBrowserInPrivateMode), 112},
		{"GAO.pLinkedDevice", unsafe.Offsetof(gao.pLinkedDevice), 120},
		{"GAO.bAutoFill", unsafe.Offsetof(gao.bAutoFill), 128},
		{"GAO.cbJsonExt", unsafe.Offsetof(gao.cbJsonExt), 132},
		{"GAO.pbJsonExt", unsafe.Offsetof(gao.pbJsonExt), 136},
		{"GAO.cCredentialHints", unsafe.Offsetof(gao.cCredentialHints), 144},
		{"GAO.ppwszCredentialHints", unsafe.Offsetof(gao.ppwszCredentialHints), 152},
		{"GAO size", unsafe.Sizeof(gao), 160},

		{"HmacSalt size", unsafe.Sizeof(hs), 32},
		{"HmacSalt.pbFirst", unsafe.Offsetof(hs.pbFirst), 8},
		{"HmacSalt.cbSecond", unsafe.Offsetof(hs.cbSecond), 16},
		{"HmacSalt.pbSecond", unsafe.Offsetof(hs.pbSecond), 24},
		{"HmacSaltValues size", unsafe.Sizeof(hsv), 24},
		{"HmacSaltValues.cCredWithHmacSecretSaltList", unsafe.Offsetof(hsv.cCredWithHmacSecretSaltList), 8},
		{"HmacSaltValues.pCredWithHmacSecretSaltList", unsafe.Offsetof(hsv.pCredWithHmacSecretSaltList), 16},

		// CREDENTIAL_ATTESTATION prefix through dwUsedTransport (VERSION_3).
		{"Att.pwszFormatType", unsafe.Offsetof(att.pwszFormatType), 8},
		{"Att.cbAuthenticatorData", unsafe.Offsetof(att.cbAuthenticatorData), 16},
		{"Att.pbAttestation", unsafe.Offsetof(att.pbAttestation), 40},
		{"Att.pvAttestationDecode", unsafe.Offsetof(att.pvAttestationDecode), 56},
		{"Att.cbAttestationObject", unsafe.Offsetof(att.cbAttestationObject), 64},
		{"Att.cbCredentialId", unsafe.Offsetof(att.cbCredentialId), 80},
		{"Att.pbCredentialId", unsafe.Offsetof(att.pbCredentialId), 88},
		{"Att.Extensions", unsafe.Offsetof(att.Extensions), 96},
		{"Att.dwUsedTransport", unsafe.Offsetof(att.dwUsedTransport), 112},

		// ASSERTION prefix through pHmacSecret (VERSION_3).
		{"Asr.pbAuthenticatorData", unsafe.Offsetof(asr.pbAuthenticatorData), 8},
		{"Asr.cbSignature", unsafe.Offsetof(asr.cbSignature), 16},
		{"Asr.Credential", unsafe.Offsetof(asr.Credential), 32},
		{"Asr.cbUserId", unsafe.Offsetof(asr.cbUserId), 56},
		{"Asr.pbUserId", unsafe.Offsetof(asr.pbUserId), 64},
		{"Asr.Extensions", unsafe.Offsetof(asr.Extensions), 72},
		{"Asr.cbCredLargeBlob", unsafe.Offsetof(asr.cbCredLargeBlob), 88},
		{"Asr.pbCredLargeBlob", unsafe.Offsetof(asr.pbCredLargeBlob), 96},
		{"Asr.dwCredLargeBlobStatus", unsafe.Offsetof(asr.dwCredLargeBlobStatus), 104},
		{"Asr.pHmacSecret", unsafe.Offsetof(asr.pHmacSecret), 112},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

// TestWebAuthnHRESULTClassification tests the production HRESULT mapping:
// only NTE_NOT_FOUND is a missing credential; cancel, timeout, no device and
// rejected/unsupported requests are not.
func TestWebAuthnHRESULTClassification(t *testing.T) {
	if err := webauthnHRError("x", hrNTENotFound); !errors.Is(err, errFIDO2CredentialMissing) {
		t.Errorf("NTE_NOT_FOUND: %v does not wrap errFIDO2CredentialMissing", err)
	}
	for _, hr := range []uint32{hrNTEUserCancelled, hrCancelled, hrTimeout, hrNTEDeviceNotFound,
		hrNTEInvalidParam, hrNTENotSupported, hrWin32NotSupported, hrNTEKeysetFull, 0x80004005} {
		if err := webauthnHRError("x", hr); errors.Is(err, errFIDO2CredentialMissing) {
			t.Errorf("%#x classified as credential missing: %v", hr, err)
		}
	}
	err := webauthnHRError("x", hrNTEInvalidParam)
	for _, want := range []string{"rejected the request", "or a pqvolt bug", "0x80090027"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("NTE_INVALID_PARAMETER error %q lacks %q", err, want)
		}
	}
}

// TestWebAuthnDeviceRefusesInTests: Create and Derive on the real device hit
// realFIDO2Guard before touching webauthn.dll. Checked only once the guard
// itself is known to panic, so a broken guard never reaches a real prompt.
func TestWebAuthnDeviceRefusesInTests(t *testing.T) {
	t.Setenv("NVOLT_TEST_REAL_FIDO2", "")
	if !realFIDO2GuardPanics() {
		t.Fatal("realFIDO2Guard does not panic; not calling the real device")
	}
	for name, call := range map[string]func(){
		"Create": func() { (&webauthnDevice{}).Create(fido2RPID, "m") },
		"Derive": func() { (&webauthnDevice{}).Derive([]byte{1}, []byte{2}) },
	} {
		func() {
			defer func() {
				if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "called from a test") {
					t.Errorf("%s: want the realFIDO2Guard panic, got %v", name, r)
				}
			}()
			call()
		}()
	}
}

// hint16 is a test UTF-16 "security-key" (no windows package needed).
func hint16() []*uint16 {
	u := make([]uint16, 0, 13)
	for _, r := range "security-key" {
		u = append(u, uint16(r))
	}
	u = append(u, 0)
	return []*uint16{&u[0]}
}

func utf16At(p *uint16) string {
	var b []rune
	for ; *p != 0; p = (*uint16)(unsafe.Add(unsafe.Pointer(p), 2)) {
		b = append(b, rune(*p))
	}
	return string(b)
}

// TestWebAuthnMakeCredOptionsSecurityKeyOnly (rc2 UX3-c): cross-platform
// attachment and UV always; the "security-key" hint (options v8) only when
// webauthn.dll reports API 8+, else the v4 options as before.
func TestWebAuthnMakeCredOptionsSecurityKeyOnly(t *testing.T) {
	ext := &webauthnExtension{}
	for _, tc := range []struct {
		api         uint32
		wantVersion uint32
		wantHints   bool
	}{{4, 4, false}, {5, 4, false}, {7, 4, false}, {8, 8, true}, {9, 8, true}} {
		o := webauthnMakeCredOptionsFor(tc.api, ext, hint16())
		if o.dwVersion != tc.wantVersion {
			t.Errorf("api %d: dwVersion %d, want %d", tc.api, o.dwVersion, tc.wantVersion)
		}
		if o.dwAuthenticatorAttachment != webauthnAttachCrossPlatform || o.dwUserVerificationRequirement != webauthnUVRequired {
			t.Errorf("api %d: attachment %d uv %d", tc.api, o.dwAuthenticatorAttachment, o.dwUserVerificationRequirement)
		}
		if o.Extensions.cExtensions != 1 || o.Extensions.pExtensions != ext || o.bEnablePrf != 0 ||
			o.bRequireResidentKey != 0 || o.bPreferResidentKey != 0 {
			t.Errorf("api %d: hmac-secret extension / resident-key fields changed: %+v", tc.api, o)
		}
		if got := o.cCredentialHints == 1 && o.ppwszCredentialHints != nil; got != tc.wantHints {
			t.Fatalf("api %d: hints set = %v, want %v", tc.api, got, tc.wantHints)
		}
		if tc.wantHints {
			if h := utf16At(*o.ppwszCredentialHints); h != "security-key" {
				t.Errorf("api %d: hint %q", tc.api, h)
			}
		} else if o.cCredentialHints != 0 || o.ppwszCredentialHints != nil {
			t.Errorf("api %d: hint fields set beyond the struct version", tc.api)
		}
	}
}

// TestWebAuthnGetAssertOptionsSecurityKeyOnly (rc2 UX3-c): the credential is
// in pAllowCredentialList with transports USB|NFC only (no hybrid, no
// internal), the v1 CredentialList is empty, the PRF path (dwFlags 0, salt
// in pHmacSecretSaltValues) is unchanged, hints only on API 8+.
func TestWebAuthnGetAssertOptionsSecurityKeyOnly(t *testing.T) {
	id := []byte{1, 2, 3, 4}
	ct := hint16()[0]
	allow := webauthnAllowListFor(id, ct)
	hsv := &webauthnHMACSecretSaltValues{}
	if allow.cCredentials != 1 || allow.ppCredentials == nil {
		t.Fatalf("allow list %+v", allow)
	}
	ex := *allow.ppCredentials
	if ex.dwVersion != 1 || ex.cbId != 4 || ex.pbId != &id[0] || ex.pwszCredentialType != ct {
		t.Errorf("credential ex %+v", ex)
	}
	if ex.dwTransports != 0x03 || ex.dwTransports&(webauthnTransportHybrid|webauthnTransportInternal|webauthnTransportBLE) != 0 {
		t.Errorf("dwTransports %#x, want USB|NFC (0x3)", ex.dwTransports)
	}
	for _, tc := range []struct {
		api         uint32
		wantVersion uint32
		wantHints   bool
	}{{4, 6, false}, {7, 6, false}, {8, 8, true}, {9, 8, true}} {
		o := webauthnGetAssertOptionsFor(tc.api, allow, hsv, hint16())
		if o.dwVersion != tc.wantVersion {
			t.Errorf("api %d: dwVersion %d, want %d", tc.api, o.dwVersion, tc.wantVersion)
		}
		if o.pAllowCredentialList != allow || o.CredentialList.cCredentials != 0 || o.CredentialList.pCredentials != nil {
			t.Errorf("api %d: allow list not (only) in pAllowCredentialList", tc.api)
		}
		if o.dwFlags != 0 || o.pHmacSecretSaltValues != hsv || o.dwAuthenticatorAttachment != webauthnAttachCrossPlatform ||
			o.dwUserVerificationRequirement != webauthnUVRequired {
			t.Errorf("api %d: PRF/attachment/UV fields changed: %+v", tc.api, o)
		}
		if got := o.cCredentialHints == 1 && o.ppwszCredentialHints != nil; got != tc.wantHints {
			t.Errorf("api %d: hints set = %v, want %v", tc.api, got, tc.wantHints)
		}
		if !tc.wantHints && (o.cCredentialHints != 0 || o.ppwszCredentialHints != nil) {
			t.Errorf("api %d: hint fields set beyond the struct version", tc.api)
		}
	}
}

// TestWebAuthnUsedTransportRefusal (rc2 UX3-c): MakeCredential output is
// accepted only for USB or NFC; hybrid (phone), internal (Windows Hello),
// BLE, test, smart card, none, or an attestation too old to say, fail closed.
func TestWebAuthnUsedTransportRefusal(t *testing.T) {
	for _, tr := range []uint32{webauthnTransportUSB, webauthnTransportNFC} {
		if err := checkWebauthnUsedTransport(&webauthnCredentialAttestation{dwVersion: 3, dwUsedTransport: tr}); err != nil {
			t.Errorf("transport %#x refused: %v", tr, err)
		}
	}
	for _, tr := range []uint32{0, webauthnTransportHybrid, webauthnTransportInternal, webauthnTransportBLE,
		webauthnTransportTest, webauthnTransportSmartCard, webauthnTransportUSB | webauthnTransportHybrid} {
		err := checkWebauthnUsedTransport(&webauthnCredentialAttestation{dwVersion: 8, dwUsedTransport: tr})
		if err == nil || !strings.Contains(err.Error(), "seal needs a USB/NFC security key") {
			t.Errorf("transport %#x: want refusal, got %v", tr, err)
		}
	}
	err := checkWebauthnUsedTransport(&webauthnCredentialAttestation{dwVersion: 8, dwUsedTransport: webauthnTransportHybrid})
	if err == nil || !strings.Contains(err.Error(), "phone/platform authenticator, not a security key") ||
		!strings.Contains(err.Error(), "hybrid") {
		t.Errorf("hybrid: %v", err)
	}
	if err := checkWebauthnUsedTransport(&webauthnCredentialAttestation{dwVersion: 2, dwUsedTransport: webauthnTransportUSB}); err == nil {
		t.Error("attestation v2 (no dwUsedTransport) accepted")
	}
}

// TestWebAuthnDeriveVerifyOneDialog (rc2 UX3 item 2): the second hmac-secret
// output must equal the first (same salt sent twice); only a checked output
// is reused, and only for the same credential and salt.
func TestWebAuthnDeriveVerifyOneDialog(t *testing.T) {
	a := []byte{1, 2, 3}
	if ok, err := checkWebauthnSecondOutput(a, []byte{1, 2, 3}); !ok || err != nil {
		t.Errorf("equal outputs: %v %v", ok, err)
	}
	if ok, err := checkWebauthnSecondOutput(a, nil); ok || err != nil {
		t.Errorf("no second output: want unverified, no error; got %v %v", ok, err)
	}
	if ok, err := checkWebauthnSecondOutput(a, []byte{1, 2, 4}); ok || err == nil {
		t.Errorf("different outputs: want error, got %v %v", ok, err)
	}
	var c webauthnDerived
	if c.lookup([]byte{9}, []byte{8}) != nil {
		t.Error("empty cache hit")
	}
	c.store([]byte{9}, []byte{8}, a)
	got := c.lookup([]byte{9}, []byte{8})
	if string(got) != string(a) {
		t.Errorf("lookup %v", got)
	}
	got[0] = 0xff // a copy: the caller may wipe it
	if c.lookup([]byte{9}, []byte{8})[0] != 1 {
		t.Error("lookup returned the cached slice itself")
	}
	if c.lookup([]byte{9}, []byte{7}) != nil || c.lookup([]byte{6}, []byte{8}) != nil {
		t.Error("hit for another salt or credential")
	}
}

// TestWindowsFIDO2PathWiring (rc1 C4): the Windows entry points follow
// windowsFIDO2Path. No device is touched: the default path builds nothing,
// and the direct path stops at loading libfido2 (LIBFIDO2_PATH unset) or at
// the elevation refusal, depending on how the test runs.
func TestWindowsFIDO2PathWiring(t *testing.T) {
	t.Setenv("NVOLT_TEST_REAL_FIDO2", "")
	t.Setenv(libfido2EnvPath, "")
	t.Setenv(fido2DirectEnv, "")
	if err := fido2Available(); err != nil {
		t.Errorf("default path: fido2Available = %v", err)
	}
	if err := fido2AutoReady(); err != nil {
		t.Errorf("default path: fido2AutoReady = %v", err)
	}
	if !FIDO2PINAskedByWindows() {
		t.Error("default path: the FIDO2 PIN must be Windows' (webauthn.dll)")
	}

	t.Setenv(fido2DirectEnv, "yes")
	if err := fido2Available(); err == nil || !strings.Contains(err.Error(), fido2DirectEnv) {
		t.Errorf("bad value: fido2Available = %v", err)
	}
	if _, err := NewFIDO2Sealer("m-test"); err == nil || !strings.Contains(err.Error(), fido2DirectEnv) {
		t.Errorf("bad value: NewFIDO2Sealer = %v", err)
	}
	if !FIDO2PINAskedByWindows() {
		t.Error("bad value: a refused setting must not turn the shared PIN on")
	}

	t.Setenv(fido2DirectEnv, "1")
	_, err := NewFIDO2Sealer("m-test")
	if windows.GetCurrentProcessToken().IsElevated() {
		if err == nil || !strings.Contains(err.Error(), libfido2EnvPath) {
			t.Errorf("opt-in, elevated, no LIBFIDO2_PATH: %v", err)
		}
		if FIDO2PINAskedByWindows() {
			t.Error("opt-in, elevated: pqvolt asks the FIDO2 PIN (libfido2)")
		}
	} else {
		if err == nil || !strings.Contains(err.Error(), "not elevated") {
			t.Errorf("opt-in, not elevated: %v", err)
		}
		if !FIDO2PINAskedByWindows() {
			t.Error("opt-in, not elevated: refused, the PIN stays Windows'")
		}
	}
}
