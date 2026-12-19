//go:build !unix

package postage

import (
	"errors"
	"fmt"
	"os"
)

// ErrLogLocked is a record of stamps used another process holds.
var ErrLogLocked = errors.New("postage: the record of stamps used is in use by another process")

// lock takes the lock by creating the lock file, which the release
// removes. A command that was killed leaves the file behind; remove it by
// hand once no other process holds it.
func lockLog(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%w: remove %s if no other process holds it", ErrLogLocked, path)
	}
	if err != nil {
		return nil, err
	}
	f.Close()
	return func() { _ = os.Remove(path) }, nil
}

// syncLogDir makes a rename in dir durable where the platform can; where
// a directory cannot be synced the rename stands as the platform leaves it.
func syncLogDir(dir string) error {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
