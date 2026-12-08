// Package atomicfile writes files atomically and durably: a uniquely named
// temp file in the target directory, written and fsynced, then renamed over
// the target, then the directory fsynced (best effort: Windows cannot fsync a
// directory). Pure Go, standard library only.
package atomicfile

import (
	"fmt"
	"os"
	"path/filepath"
)

// Write writes data to path with permission perm, creating the parent
// directory with dirPerm. A crash or error leaves either the old file or the
// new one, never a partial file; a failed call removes its temp file. Temp
// files are named "<base>.<random>.tmp" next to the target.
func Write(path string, data []byte, perm, dirPerm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temporary file: %w", err)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("failed to write temporary file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("failed to sync temporary file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to close temporary file: %w", err)
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return fmt.Errorf("failed to set permissions on temporary file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("failed to rename temporary file: %w", err)
	}
	ok = true
	SyncDir(dir)
	return nil
}

// SyncDir fsyncs directory dir so a rename or create in it is durable.
// Errors are ignored (not supported on every platform).
func SyncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
