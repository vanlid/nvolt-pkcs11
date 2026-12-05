// Package seal protects the 64-byte ML-KEM seed at rest. A Sealer turns the
// seed into an opaque payload; the core frames it into a blob stored on the
// device. Since rc2 (item 20G) a bound blob (bound.go) may also be published
// in the vault as machines/<id>.json pq.sealed_seed; the seed itself never
// leaves the device unsealed.
//
// Blob layout (shared by every sealer):
//
//	"NVPQ1" | uint16 big-endian len(name) | name | sealer payload
//
// Sealer contract:
//   - Seal/Unseal handle ONLY the sealer's payload. The "NVPQ1"|name framing
//     is added and checked by the core (SealSeed/UnsealSeed), never by a
//     sealer, so hardware sealers implemented in Kotlin/Swift/PKCS#11 never
//     parse or build the header.
//   - Name() is a stable identifier ("software", "tpm", "fido2", "keychain",
//     "strongbox"); UnsealSeed refuses a blob written under another name.
//   - Anything a sealer must bind (machine ID, key handle, credential ID) is
//     fixed when the sealer is constructed; the interface has no AAD
//     parameter.
//   - A sealer may authenticate its own name/context internally (the
//     software sealer uses the blob header bytes as GCM AAD).
package seal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/iluxav/nvolt/pkg/core/atomicfile"
)

// Magic starts every sealed blob.
const Magic = "NVPQ1"

// FileMode is the permission a sealed blob file must be written with.
const FileMode = 0o600

// dirMode is the permission of the directory holding sealed blobs.
const dirMode = 0o700

// Sealer seals and unseals the ML-KEM seed (payload only, see the package doc).
type Sealer interface {
	Name() string
	Seal(seed []byte) ([]byte, error)
	Unseal(payload []byte) ([]byte, error)
}

// SealSeed seals seed with s and frames the payload as a blob.
func SealSeed(s Sealer, seed []byte) ([]byte, error) {
	if s == nil {
		return nil, errors.New("seal: no sealer")
	}
	payload, err := s.Seal(seed)
	if err != nil {
		return nil, err
	}
	return EncodeBlob(s.Name(), payload)
}

// UnsealSeed parses a blob, checks it was written by a sealer named s.Name()
// and unseals its payload with s.
func UnsealSeed(s Sealer, blob []byte) ([]byte, error) {
	if s == nil {
		return nil, errors.New("seal: no sealer")
	}
	name, payload, err := DecodeBlob(blob)
	if err != nil {
		return nil, err
	}
	if name != s.Name() {
		return nil, fmt.Errorf("seal: blob sealed by %q, not %q", name, s.Name())
	}
	return s.Unseal(payload)
}

// SealedPath is <home>/.nvolt/pq/<machineID>.sealed (write it with WriteSealed).
func SealedPath(home, machineID string) string {
	return filepath.Join(home, ".nvolt", "pq", machineID+".sealed")
}

// WriteSealed writes blob to path atomically (temp file + rename) with
// FileMode, creating the parent directory with mode 0700. An existing parent
// directory that is group/world accessible is tightened to 0700 (rc2 item
// 25 F; unix only, Windows has no such mode bits). The rename is made
// durable with a directory fsync (best effort).
func WriteSealed(path string, blob []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if st.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(dir, dirMode); err != nil {
				return fmt.Errorf("seal: tighten %s to %o: %w", dir, dirMode, err)
			}
		}
	}
	f, err := os.CreateTemp(dir, ".sealed-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Chmod(FileMode); err != nil {
		return fail(err)
	}
	if _, err := f.Write(blob); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	atomicfile.SyncDir(dir)
	return nil
}

// EncodeBlob builds a blob from a sealer name and its payload. The name must
// be 1..65535 bytes.
func EncodeBlob(name string, payload []byte) ([]byte, error) {
	if name == "" || len(name) > 0xffff {
		return nil, fmt.Errorf("seal: sealer name length %d out of range", len(name))
	}
	b := make([]byte, 0, len(Magic)+2+len(name)+len(payload))
	b = append(b, Magic...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
	b = append(b, name...)
	return append(b, payload...), nil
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
