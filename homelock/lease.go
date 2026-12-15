//go:build unix

package homelock

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrLeased is a home whose lease does not let this host use it: it names
// another host, or it cannot be read. Every *LeaseError matches it.
var ErrLeased = errors.New("homelock: the home is leased to another host")

// leaseVersion is the lease file's format.
const leaseVersion = 1

// maxLease bounds what is read of a lease file; one is a few hundred bytes.
const maxLease = 4096

// Lease is the lease file: the host that uses a home.
//
// A home may be copied or shared, so the file holds nothing of the host
// that matters there. Machine and Boot are keyed hashes of the operating
// system's identifiers, never the identifiers, and they say only "the same
// as before" or "not". Host is the host's name as the host itself reports
// it, kept in the clear so a refusal can say which host to look at.
type Lease struct {
	// Version is the format, 1.
	Version int `json:"v"`
	// Host is the holder's host name.
	Host string `json:"host"`
	// Machine is a hash of the holder's machine identifier, empty where
	// the system has none.
	Machine string `json:"machine,omitempty"`
	// HostID is a hash of the identity the holder's application gave it
	// (Options.HostID), empty when it gave none. A lease that has one is
	// held by that identity alone, whatever the machine and the name.
	HostID string `json:"hostid,omitempty"`
	// Boot is a hash of the holder's boot identifier, empty where the
	// system has none. A lease whose Boot is not the host's current one
	// was written before the host last started, so the process that wrote
	// it is gone.
	Boot string `json:"boot,omitempty"`
	// Since is when this host took the home, or last started and took it
	// again. It does not move while the same boot keeps using the home.
	Since time.Time `json:"since"`
}

// LeaseError is a refusal by the lease. It matches ErrLeased.
type LeaseError struct {
	// Home is the home that was refused.
	Home string
	// Holder is the lease that refused it, nil when the file could not be
	// read as a lease.
	Holder *Lease
	// Unreadable is why the file could not be read as a lease, when
	// Holder is nil.
	Unreadable string
	// Override is Options.Override: how the user takes the lease.
	Override string
	// Self is this host's name, as a lease would record it.
	Self string
	// Nameless is set when this host has nothing a lease could know it
	// by: no machine identifier, no Options.HostID, and a name every host
	// has (localhost).
	Nameless bool
}

func (e *LeaseError) Error() string {
	how := e.Override
	if how == "" {
		how = "the option that takes the lease"
	}
	if e.Holder == nil {
		return fmt.Sprintf("homelock: the lease of the home %s cannot be read (%s), so the host that uses it is unknown and a process there cannot be seen from this host. If no other host uses this home, run once with %s to write a new lease",
			e.Home, e.Unreadable, how)
	}
	since := e.Holder.Since.UTC().Format(time.RFC3339)
	switch {
	case e.Nameless:
		return fmt.Sprintf("homelock: the home %s is leased (to %q, since %s), and this host has nothing to be told apart by: no machine identifier, and the name %q. If the lease is this host's, give the application a host id that stays the same across restarts, then run once with %s; if it is another host's and nothing there uses this home any more, run once with %s to move the lease to this host",
			e.Home, e.Holder.Host, since, e.Self, how, how)
	case e.Holder.Host == e.Self:
		return fmt.Sprintf("homelock: the home %s is leased to a host with this host's name, %q, and a different machine identity (since %s): a reinstall, a clone, or a container made again? A process using the home there cannot be seen from this host, and two hosts that use one home spend the same coin twice. If nothing else uses this home any more, run once with %s to move the lease to this host",
			e.Home, e.Self, since, how)
	}
	return fmt.Sprintf("homelock: the home %s is leased to the host %q (since %s). A process using it there cannot be seen from this host, and two hosts that use one home spend the same coin twice. If nothing on %q uses this home any more, run once with %s to move the lease to this host",
		e.Home, e.Holder.Host, e.Holder.Since.UTC().Format(time.RFC3339), e.Holder.Host, how)
}

// Is makes every lease refusal match ErrLeased.
func (e *LeaseError) Is(target error) bool { return target == ErrLeased }

// ReadLease reads a home's lease without taking anything: for a command
// that reports on a home. No lease file is fs.ErrNotExist; a file that is
// not a lease is a *LeaseError.
func ReadLease(home string) (*Lease, error) {
	f, err := os.Open(filepath.Join(home, LeaseFile)) //nolint:gosec // the home's own file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxLease+1))
	if err != nil {
		return nil, err
	}
	l, why := parseLease(b)
	if why != "" {
		return nil, &LeaseError{Home: home, Unreadable: why}
	}
	return l, nil
}

// parseLease reads a lease file's bytes. A file that is not a lease this
// version reads answers why.
func parseLease(b []byte) (*Lease, string) {
	if len(b) > maxLease {
		return nil, "it is too large"
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, "it is empty"
	}
	var l Lease
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&l); err != nil {
		return nil, "it is not a lease"
	}
	if dec.More() {
		return nil, "it is not a lease"
	}
	switch {
	case l.Version != leaseVersion:
		return nil, fmt.Sprintf("its version is %d, and this program reads version %d", l.Version, leaseVersion)
	case !plainName(l.Host):
		return nil, "it names no host"
	case !hashField(l.Machine) || !hashField(l.Boot) || !hashField(l.HostID):
		return nil, "it is not a lease"
	}
	return &l, ""
}

// plainName reports whether s can be printed as a host name: 1 to 255
// printable ASCII characters. The name comes from a file another host
// wrote and goes to a terminal.
func plainName(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' || s[i] == '"' || s[i] == '\\' {
			return false
		}
	}
	return true
}

// hashField reports whether s is empty or what digest writes.
func hashField(s string) bool {
	if s == "" {
		return true
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == digestLen && s == strings.ToLower(s)
}

// identity is this host, as a lease records it. hostID is the hash of
// Options.HostID, which identify does not set.
type identity struct{ host, machine, boot, hostID string }

// self answers this host's identity; tests stand another host in.
var self = identify

// digestLen is the bytes of a hash kept in a lease.
const digestLen = 16

// digest is the keyed hash of a system identifier a lease keeps: HMAC-SHA256
// with the identifier as the key over a fixed label, cut to digestLen bytes.
// The identifier cannot be recovered from it, and it equals no hash of the
// same identifier another program makes. An empty identifier has none.
func digest(label, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	m := hmac.New(sha256.New, []byte(raw))
	m.Write([]byte("bcommon homelock v1 " + label))
	return hex.EncodeToString(m.Sum(nil)[:digestLen])
}

// identify reads this host's name and hashes its machine and boot
// identifiers. A host that cannot say its own name is an error: a lease
// that names nobody could refuse nobody by name.
func identify() (identity, error) {
	host, err := os.Hostname()
	if err != nil {
		return identity{}, fmt.Errorf("homelock: this host's name: %w", err)
	}
	if host == "" {
		// A host with no name is written as the name every host has,
		// which sameHost takes for no identity.
		host = "localhost"
	}
	if !plainName(host) {
		return identity{}, fmt.Errorf("homelock: this host's name %q cannot be written to a lease", host)
	}
	return identity{host: host, machine: digest("machine", usableMachine(machineID())), boot: digest("boot", bootID())}, nil
}

// usableMachine is a machine identifier that can tell hosts apart, or
// nothing: an empty one, and "uninitialized", which systemd writes to
// /etc/machine-id in an image before its first boot and every host made
// from the image then has, are none.
func usableMachine(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "uninitialized" {
		return ""
	}
	return raw
}

// nameless reports whether a host name is one every host has, and so tells
// no host from another.
func nameless(host string) bool {
	switch strings.ToLower(host) {
	case "", "localhost", "localhost.localdomain":
		return true
	}
	return false
}

// sameHost reports whether a lease is this host's.
//
//   - Where either side has an application's host id, that alone decides:
//     both have one and they are equal.
//   - Where both have a machine identifier, it must be equal, and so must
//     the host name or the boot. Machines made from one image share a
//     machine identifier until it is made again, and what tells two of them
//     apart is that they have neither a name nor a boot in common. A host
//     that was renamed keeps its homes until it next starts.
//   - Otherwise the host names decide, unless either is a name every host
//     has (localhost): then only the same boot is the same host.
func (l *Lease) sameHost(me identity) bool {
	sameBoot := l.Boot != "" && l.Boot == me.boot
	switch {
	case l.HostID != "" || me.hostID != "":
		return l.HostID == me.hostID
	case l.Machine != "" && me.machine != "":
		return l.Machine == me.machine && (l.Host == me.host || sameBoot)
	case nameless(l.Host) || nameless(me.host):
		return sameBoot
	}
	return l.Host == me.host
}

// anonymous reports whether this host has nothing a lease could know it by.
func (me identity) anonymous() bool {
	return me.hostID == "" && me.machine == "" && nameless(me.host)
}

// sweep removes what a writeLease that did not finish left in the home. The
// caller holds the flock, so no temporary file there is in use.
func sweep(home string) {
	left, _ := filepath.Glob(filepath.Join(home, LeaseFile+".tmp-*"))
	for _, name := range left {
		_ = os.Remove(name)
	}
}

// lease checks the home's lease for this host and writes it where it is
// absent, stale or being taken. The caller holds the flock, so no other
// process on this host is here at the same time.
func lease(home string, opt Options) error {
	sweep(home)
	me, err := self()
	if err != nil {
		return err
	}
	me.hostID = digest("hostid", opt.HostID)
	refuse := func(le *LeaseError) error {
		le.Override, le.Self = opt.Override, me.host
		le.Nameless = le.Holder != nil && me.anonymous()
		return le
	}
	if !opt.TakeLease {
		held, err := ReadLease(home)
		var le *LeaseError
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case errors.As(err, &le):
			return refuse(le)
		case err != nil:
			return err
		case !held.sameHost(me):
			return refuse(&LeaseError{Home: home, Holder: held})
		case held.Host == me.host && held.Machine == me.machine && held.Boot == me.boot && held.HostID == me.hostID:
			// The same host and the same boot: the file stays as it is,
			// so a tree that is copied between hosts has nothing to copy.
			return nil
		}
	}
	mine := Lease{Version: leaseVersion, Host: me.host, Machine: me.machine, HostID: me.hostID, Boot: me.boot, Since: time.Now().UTC().Truncate(time.Second)}
	if err := writeLease(home, &mine); err != nil {
		return err
	}
	// On a shared tree another host may have written its lease in the same
	// moment; the rename that came last is the one both now read.
	now, err := ReadLease(home)
	if err != nil {
		return err
	}
	if now.Host != mine.Host || now.Machine != mine.Machine || now.HostID != mine.HostID || now.Boot != mine.Boot || !now.Since.Equal(mine.Since) {
		return refuse(&LeaseError{Home: home, Holder: now})
	}
	return nil
}

// writeLease replaces the lease file whole: a temporary file in the home,
// synced, then renamed over it, so a reader sees the old lease or the new
// one and a crash leaves no half of either.
func writeLease(home string, l *Lease) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(home, LeaseFile+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		return fail(err)
	}
	if err := os.Rename(name, filepath.Join(home, LeaseFile)); err != nil {
		return fail(err)
	}
	if d, err := os.Open(home); err == nil { //nolint:gosec // the home's own directory
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
