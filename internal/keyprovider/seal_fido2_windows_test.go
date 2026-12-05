//go:build windows && (amd64 || arm64)

package keyprovider

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unsafe"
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

		{"Extension size", unsafe.Sizeof(ext), 24},
		{"Extension.cbExtension", unsafe.Offsetof(ext.cbExtension), 8},
		{"Extension.pvExtension", unsafe.Offsetof(ext.pvExtension), 16},
		{"Extensions size", unsafe.Sizeof(exts), 16},

		// MAKE_CREDENTIAL_OPTIONS, fields through VERSION_4.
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
		{"MCO size", unsafe.Sizeof(mco), 96},

		// GET_ASSERTION_OPTIONS, fields through VERSION_6.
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
		{"GAO size", unsafe.Sizeof(gao), 120},

		{"HmacSalt size", unsafe.Sizeof(hs), 32},
		{"HmacSalt.pbFirst", unsafe.Offsetof(hs.pbFirst), 8},
		{"HmacSalt.cbSecond", unsafe.Offsetof(hs.cbSecond), 16},
		{"HmacSalt.pbSecond", unsafe.Offsetof(hs.pbSecond), 24},
		{"HmacSaltValues size", unsafe.Sizeof(hsv), 24},
		{"HmacSaltValues.cCredWithHmacSecretSaltList", unsafe.Offsetof(hsv.cCredWithHmacSecretSaltList), 8},
		{"HmacSaltValues.pCredWithHmacSecretSaltList", unsafe.Offsetof(hsv.pCredWithHmacSecretSaltList), 16},

		// CREDENTIAL_ATTESTATION prefix through pbCredentialId (VERSION_1).
		{"Att.pwszFormatType", unsafe.Offsetof(att.pwszFormatType), 8},
		{"Att.cbAuthenticatorData", unsafe.Offsetof(att.cbAuthenticatorData), 16},
		{"Att.pbAttestation", unsafe.Offsetof(att.pbAttestation), 40},
		{"Att.pvAttestationDecode", unsafe.Offsetof(att.pvAttestationDecode), 56},
		{"Att.cbAttestationObject", unsafe.Offsetof(att.cbAttestationObject), 64},
		{"Att.cbCredentialId", unsafe.Offsetof(att.cbCredentialId), 80},
		{"Att.pbCredentialId", unsafe.Offsetof(att.pbCredentialId), 88},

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
		"Create": func() { webauthnDevice{}.Create(fido2RPID, "m") },
		"Derive": func() { webauthnDevice{}.Derive([]byte{1}, []byte{2}) },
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
