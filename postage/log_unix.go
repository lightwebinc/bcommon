//go:build unix

package postage

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// ErrLogLocked is a record of stamps used another process holds.
var ErrLogLocked = errors.New("postage: the record of stamps used is in use by another process")

// lock takes the lock file at path. The returned function releases it.
func lockLog(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s", ErrLogLocked, path)
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // a file descriptor
		_ = f.Close()
	}, nil
}

// syncLogDir makes a rename in dir durable.
func syncLogDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
