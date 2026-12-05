package pkcs11

import "testing"

func TestCryptokiCallErrorUsesCKRName(t *testing.T) {
	if got := cryptokiCallError("C_Initialize", 0x6).Error(); got != "C_Initialize: CKR_FUNCTION_FAILED" {
		t.Fatalf("got %q", got)
	}
	if got := cryptokiCallError("C_GetFunctionList", 0x7FFF).Error(); got != "C_GetFunctionList: CKR_0x00007FFF" {
		t.Fatalf("got %q", got)
	}
}
