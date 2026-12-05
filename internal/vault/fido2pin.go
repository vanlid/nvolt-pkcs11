package vault

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"

	"github.com/iluxav/nvolt/pkg/types"
)

// The shared PIV/FIDO2 PIN preference (rc2 UX3-a): key_source.fido2_pin in
// this home's machine-info.json. Only the preference is stored, never a PIN.
//
// A command may change it while it runs (the fido2 sealer turns it off after
// a wrong FIDO2 PIN, or the user answers the one-time question) and later
// save a key source it copied before (`machine upgrade` saves its new key
// source at the end). The change made in this process therefore wins in
// SaveMachineInfo for the same file, until ForgetFIDO2PINDecision (the end of
// the command).
var fido2PINDecision struct {
	mu    sync.Mutex
	path  string // machine-info.json the decision was written to; "" = none
	value string
}

// SetLocalFIDO2PIN writes value (types.FIDO2PINSameAsPKCS11 or
// types.FIDO2PINAsk) as key_source.fido2_pin of this home's machine-info.json
// (atomic write, other fields kept) and remembers it for this process.
func SetLocalFIDO2PIN(value string) error {
	switch value {
	case types.FIDO2PINSameAsPKCS11, types.FIDO2PINAsk:
	default:
		return fmt.Errorf("unknown fido2_pin value %q", value)
	}
	hp, err := GetHomePaths()
	if err != nil {
		return err
	}
	mi, err := LoadMachineInfoFromFile(hp.MachineInfo)
	if err != nil {
		return err
	}
	if mi.KeySource == nil {
		return errors.New("this machine has no key source to keep the FIDO2 PIN setting in")
	}
	src := *mi.KeySource
	src.FIDO2PIN = value
	mi.KeySource = &src
	fido2PINDecision.mu.Lock()
	fido2PINDecision.path = filepath.Clean(hp.MachineInfo)
	fido2PINDecision.value = value
	fido2PINDecision.mu.Unlock()
	return SaveMachineInfo(hp.MachineInfo, mi)
}

// ForgetFIDO2PINDecision drops the in-process decision (the CLI calls it
// when a command ends).
func ForgetFIDO2PINDecision() {
	fido2PINDecision.mu.Lock()
	fido2PINDecision.path, fido2PINDecision.value = "", ""
	fido2PINDecision.mu.Unlock()
}

// withFIDO2PINDecision returns machineInfo with this process's fido2_pin
// decision applied when it is saved to the file the decision was made for.
func withFIDO2PINDecision(path string, machineInfo *types.MachineInfo) *types.MachineInfo {
	if machineInfo == nil || machineInfo.KeySource == nil {
		return machineInfo
	}
	fido2PINDecision.mu.Lock()
	dpath, value := fido2PINDecision.path, fido2PINDecision.value
	fido2PINDecision.mu.Unlock()
	if dpath == "" || dpath != filepath.Clean(path) || machineInfo.KeySource.FIDO2PIN == value {
		return machineInfo
	}
	m := *machineInfo
	src := *machineInfo.KeySource
	src.FIDO2PIN = value
	m.KeySource = &src
	return &m
}
