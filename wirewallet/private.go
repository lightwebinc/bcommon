package wirewallet

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// ReadOwnedFile reads a file that holds a secret or a security setting: it
// is opened without following a symbolic link, must be a regular file
// owned by this process's user (on unix), at most limit bytes, and none of
// the permission bits in forbidden may be set (0o077 for a key, 0o022 for a
// policy others may read but not change). The checks are made on the open
// file, so the file read is the file checked.
func ReadOwnedFile(path string, limit int64, forbidden os.FileMode) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("wirewallet: %s is not a regular file", path)
	}
	if fi.Mode().Perm()&forbidden != 0 {
		return nil, fmt.Errorf("wirewallet: %s has mode %v; clear %v", path, fi.Mode().Perm(), forbidden)
	}
	if !ownedByMe(fi) {
		return nil, fmt.Errorf("wirewallet: %s is not owned by this user", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("wirewallet: " + path + " is too large")
	}
	return b, nil
}
