//go:build unix

// Package homelock is the lock an application takes on its home: the
// directory that holds its identity, its coin and its record of what it
// spent. Two holders of one home would each write the files whole and each
// spend the outputs the other already spent, so one process at a time opens
// it.
//
// The lock has two parts, because a home can live on a file tree several
// hosts share (a network file system, a synchronized folder):
//
//   - An exclusive flock on the file "lock" in the home. It is the
//     kernel's, so it ends with the process and a crash never leaves it
//     held. It excludes every other process on the same host.
//   - A lease, the file "lease" in the home, which names the host that uses
//     the home. A flock does not reach across hosts on such a tree, so a
//     process on another host cannot be seen; the lease is what refuses it.
//     The first lock writes the lease; the same host refreshes it; another
//     host is refused until it is told to take the lease (Options.TakeLease).
//     A host with no lasting identity of its own, such as a container,
//     is given one by the application (Options.HostID).
//
// The lease stays when the lock is released. Moving a home to another host
// is then an explicit act, taken once, and a home two hosts use by mistake
// is refused on the second host however long the first has been idle.
//
// The lease is a record, not an arbiter. Two hosts that take a home with no
// lease in the same moment can both succeed, and on a tree that is copied
// between hosts rather than shared, the second host sees the first one's
// lease only once it has been copied. See docs/configuration.md.
package homelock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	// LockFile is the file in a home the flock is taken on.
	LockFile = "lock"
	// LeaseFile is the file in a home that names the host using it.
	LeaseFile = "lease"
)

// ErrInUse is a home another process on this host holds.
var ErrInUse = errors.New("homelock: the home is in use by another process")

// poll paces the wait for a home another process holds.
const poll = 50 * time.Millisecond

// Options are how a home is locked. The zero value takes the lock without
// waiting and refuses a home leased to another host.
type Options struct {
	// Wait is how long to wait for a home another process on this host
	// holds before answering ErrInUse. Zero does not wait.
	Wait time.Duration
	// TakeLease moves the lease to this host whatever the lease file says:
	// another host's lease, or a file that cannot be read. It is the
	// user's word that nothing on the other host uses the home any more,
	// so an application sets it only from an explicit option, never by
	// default.
	TakeLease bool
	// Override is how the user sets TakeLease in this application, for
	// example "-take-lease" or "APP_TAKE_LEASE=1". A refusal names it.
	Override string
	// HostID, when set, is this host's identity for the lease, in place of
	// both the machine identifier and the host name: a lease is this
	// host's when it was written under the same HostID, and no other. It
	// is for a host that has no identity of its own that lasts, above all
	// a container, whose name is new each time it is made: an application
	// run in one passes a value that stays the same across restarts (the
	// deployment's name for the instance). It is hashed before it is
	// written. Empty uses what the system reports.
	HostID string
}

// Lock takes the home for this process: the flock, then the lease. The
// returned function releases the flock and leaves the lease; it may be
// called more than once.
//
// A home another process on this host holds is ErrInUse once Options.Wait
// has passed; when ctx ends first, the error is ctx's (context.Canceled or
// context.DeadlineExceeded), not ErrInUse. A home leased to another host, or whose lease cannot be
// read, is a *LeaseError, which matches ErrLeased; the flock is released
// before it is returned. A home that does not exist is the file system's
// error (fs.ErrNotExist): Lock creates the two files, never the directory.
func Lock(ctx context.Context, home string, opt Options) (unlock func(), err error) {
	f, err := os.OpenFile(filepath.Join(home, LockFile), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // the home's own file
	if err != nil {
		return nil, err
	}
	if err := flock(ctx, f, opt.Wait); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s", ErrInUse, home)
		}
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return nil, fmt.Errorf("homelock: waiting for the home %s, which another process holds: %w", home, err)
		}
		return nil, err
	}
	release := func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // a file descriptor
		_ = f.Close()
	}
	if err := lease(home, opt); err != nil {
		release()
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(release) }, nil
}

// flock takes the exclusive lock on f, trying again every poll until wait
// has passed or ctx ends. A lock still held after wait is
// syscall.EWOULDBLOCK; a wait ctx ended is ctx's error.
func flock(ctx context.Context, f *os.File, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) //nolint:gosec // a file descriptor
		if err == nil {
			return nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || !time.Now().Before(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}
