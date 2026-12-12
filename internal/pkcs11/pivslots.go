package pkcs11

import "fmt"

// PIVSlot is one PIV key slot and the CKA_ID OpenSC gives its key objects.
type PIVSlot struct {
	ID   byte   // CKA_ID (one byte)
	Slot string // PIV key reference, lower-case hex: "9a", "82", ..., "95"
}

// PIVSlots is OpenSC's fixed PIV object-ID table (src/libopensc/pkcs15-piv.c,
// prkeys[]): ids "01"-"04" for 9a/9c/9d/9e and "05"-"24" for the retired key
// slots 82-95. OpenSC writes those ids as the decimal numbers 5..24 but
// parses them as hex (sc_pkcs15_format_id), so the CKA_ID bytes are
// 0x05-0x09 then 0x10-0x24: slot 95 is CKA_ID 0x24 (URI id=%24), not 0x18.
// (rc2 blocker: the plan's id=%18 named no key on the YubiKey.)
var PIVSlots = func() []PIVSlot {
	out := []PIVSlot{{0x01, "9a"}, {0x02, "9c"}, {0x03, "9d"}, {0x04, "9e"}}
	for i := 0; i < 20; i++ {
		n := 5 + i // OpenSC's id string is the decimal n, read as hex
		id := byte((n/10)<<4 | n%10)
		out = append(out, PIVSlot{ID: id, Slot: fmt.Sprintf("%x", 0x82+i)})
	}
	return out
}()

// PIVSlotForID returns the PIV slot whose OpenSC CKA_ID is id, or "".
func PIVSlotForID(id []byte) string {
	if len(id) != 1 {
		return ""
	}
	for _, p := range PIVSlots {
		if p.ID == id[0] {
			return p.Slot
		}
	}
	return ""
}
