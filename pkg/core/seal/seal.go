// Package seal protects the 64-byte ML-KEM seed at rest. A Sealer turns the
// seed into an opaque blob stored on the device (never in a repo).
//
// Blob layout (shared by every sealer):
//
//	"NVPQ1" | uint16 big-endian len(name) | name | sealer payload
package seal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
)

// Magic starts every sealed blob.
const Magic = "NVPQ1"

// FileMode is the permission a sealed blob file must be written with.
const FileMode = 0o600

// Sealer seals and unseals the ML-KEM seed.
type Sealer interface {
	Name() string
	Seal(seed []byte) ([]byte, error)
	Unseal(blob []byte) ([]byte, error)
}

// SealedPath is <home>/.nvolt/pq/<machineID>.sealed (write it with FileMode).
func SealedPath(home, machineID string) string {
	return filepath.Join(home, ".nvolt", "pq", machineID+".sealed")
}

// EncodeBlob builds a blob from a sealer name and its payload.
func EncodeBlob(name string, payload []byte) []byte {
	b := make([]byte, 0, len(Magic)+2+len(name)+len(payload))
	b = append(b, Magic...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
	b = append(b, name...)
	return append(b, payload...)
}

// DecodeBlob splits a blob into the sealer name and its payload.
func DecodeBlob(blob []byte) (name string, payload []byte, err error) {
	if len(blob) < len(Magic)+2 || string(blob[:len(Magic)]) != Magic {
		return "", nil, errors.New("seal: not a sealed blob (bad magic)")
	}
	n := int(binary.BigEndian.Uint16(blob[len(Magic):]))
	rest := blob[len(Magic)+2:]
	if n == 0 || n > len(rest) {
		return "", nil, fmt.Errorf("seal: bad sealer name length %d", n)
	}
	return string(rest[:n]), rest[n:], nil
}
