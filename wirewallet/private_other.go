//go:build !unix

package wirewallet

import "os"

// Elsewhere there is no O_NOFOLLOW and no owner in the file's mode: a
// symbolic link is refused by Lstat before the open.
func openNoFollow(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, os.ErrPermission
	}
	return os.Open(path)
}

func ownedByMe(os.FileInfo) bool { return true }
