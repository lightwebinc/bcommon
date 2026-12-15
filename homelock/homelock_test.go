//go:build unix

package homelock

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// as stands a host in for the test and restores the real one after it.
func as(t *testing.T, id identity) {
	t.Helper()
	old := self
	self = func() (identity, error) { return id, nil }
	t.Cleanup(func() { self = old })
}

var (
	alpha = identity{host: "alpha.example", machine: digest("machine", "alpha-machine"), boot: digest("boot", "boot-1")}
	beta  = identity{host: "beta.example", machine: digest("machine", "beta-machine"), boot: digest("boot", "boot-9")}
)

func mustLock(t *testing.T, home string, opt Options) func() {
	t.Helper()
	unlock, err := Lock(context.Background(), home, opt)
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}
	return unlock
}

func leaseBytes(t *testing.T, home string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, LeaseFile))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSecondHandleRefused(t *testing.T) {
	home := t.TempDir()
	unlock := mustLock(t, home, Options{})
	if _, err := Lock(context.Background(), home, Options{}); !errors.Is(err, ErrInUse) {
		t.Fatalf("second Lock: %v, want ErrInUse", err)
	} else if !strings.Contains(err.Error(), home) {
		t.Errorf("the refusal does not name the home: %v", err)
	}
	unlock()
	unlock() // a second release is nothing
	mustLock(t, home, Options{})()
}

// TestSecondProcessRefused holds the home in another process: the flock is
// between processes, and a second handle in one process only resembles it.
func TestSecondProcessRefused(t *testing.T) {
	if home := os.Getenv("HOMELOCK_TEST_HOLD"); home != "" {
		unlock, err := Lock(context.Background(), home, Options{})
		if err != nil {
			_, _ = os.Stdout.WriteString("failed " + err.Error() + "\n")
			return
		}
		_, _ = os.Stdout.WriteString("held\n")
		_, _ = os.Stdin.Read(make([]byte, 1)) // until the parent closes it
		unlock()
		return
	}
	home := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run", "^TestSecondProcessRefused$")
	cmd.Env = append(os.Environ(), "HOMELOCK_TEST_HOLD="+home)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	if line != "held\n" {
		_ = stdin.Close()
		_ = cmd.Wait()
		t.Fatalf("the holder answered %q", line)
	}
	if _, err := Lock(context.Background(), home, Options{}); !errors.Is(err, ErrInUse) {
		t.Errorf("Lock while another process holds the home: %v, want ErrInUse", err)
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	// The holder ended, and its lock with it; its lease is this host's.
	mustLock(t, home, Options{})()
}

func TestWait(t *testing.T) {
	home := t.TempDir()
	unlock := mustLock(t, home, Options{})

	start := time.Now()
	if _, err := Lock(context.Background(), home, Options{Wait: 120 * time.Millisecond}); !errors.Is(err, ErrInUse) {
		t.Fatalf("Lock past its wait: %v, want ErrInUse", err)
	}
	if d := time.Since(start); d < 120*time.Millisecond {
		t.Errorf("gave up after %s, before its wait", d)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	if _, err := Lock(ctx, home, Options{Wait: time.Minute}); !errors.Is(err, ErrInUse) {
		t.Fatalf("Lock with an ended context: %v, want ErrInUse", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("an ended context still waited %s", d)
	}

	go func() {
		time.Sleep(100 * time.Millisecond)
		unlock()
	}()
	second, err := Lock(context.Background(), home, Options{Wait: 10 * time.Second})
	if err != nil {
		t.Fatalf("Lock waiting for a release: %v", err)
	}
	second()
}

func TestMissingHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "absent")
	if _, err := Lock(context.Background(), home, Options{}); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Lock on no directory: %v, want fs.ErrNotExist", err)
	}
	if _, err := os.Stat(home); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Lock created the home: %v", err)
	}
}

func TestLeaseWrittenThenKept(t *testing.T) {
	home := t.TempDir()
	as(t, alpha)
	if _, err := ReadLease(home); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ReadLease before any lock: %v, want fs.ErrNotExist", err)
	}
	mustLock(t, home, Options{})()

	l, err := ReadLease(home)
	if err != nil {
		t.Fatal(err)
	}
	if l.Version != 1 || l.Host != alpha.host || l.Machine != alpha.machine || l.Boot != alpha.boot || time.Since(l.Since) > time.Minute {
		t.Errorf("lease %+v", l)
	}
	fi, err := os.Stat(filepath.Join(home, LeaseFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("lease mode %o, want 600", fi.Mode().Perm())
	}
	if fi, err = os.Stat(filepath.Join(home, LockFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("lock file: %v %v, want mode 600", fi, err)
	}

	// The same host and boot: the released lease stays, byte for byte, and
	// is not written again.
	before := leaseBytes(t, home)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(home, LeaseFile), old, old); err != nil {
		t.Fatal(err)
	}
	mustLock(t, home, Options{})()
	if after := leaseBytes(t, home); string(after) != string(before) {
		t.Errorf("lease rewritten:\n%s\n%s", before, after)
	}
	if fi, _ = os.Stat(filepath.Join(home, LeaseFile)); !fi.ModTime().Equal(old) {
		t.Errorf("the lease file was written again at %s", fi.ModTime())
	}
	noTemps(t, home)
}

func noTemps(t *testing.T, home string) {
	t.Helper()
	ents, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != LockFile && e.Name() != LeaseFile {
			t.Errorf("left in the home: %s", e.Name())
		}
	}
}

func TestLeaseSameHostNewBoot(t *testing.T) {
	home := t.TempDir()
	as(t, alpha)
	mustLock(t, home, Options{})()
	first, _ := ReadLease(home)

	rebooted := alpha
	rebooted.boot = digest("boot", "boot-2")
	as(t, rebooted)
	mustLock(t, home, Options{})()
	l, err := ReadLease(home)
	if err != nil {
		t.Fatal(err)
	}
	if l.Boot != rebooted.boot || l.Host != alpha.host || l.Machine != alpha.machine {
		t.Errorf("lease after a new boot %+v (was %+v)", l, first)
	}
	noTemps(t, home)
}

func TestLeaseOtherHostRefused(t *testing.T) {
	home := t.TempDir()
	as(t, alpha)
	mustLock(t, home, Options{})()
	before := leaseBytes(t, home)

	as(t, beta)
	_, err := Lock(context.Background(), home, Options{Override: "-take-lease"})
	var le *LeaseError
	if !errors.As(err, &le) || !errors.Is(err, ErrLeased) {
		t.Fatalf("Lock on another host's home: %v, want a *LeaseError matching ErrLeased", err)
	}
	if errors.Is(err, ErrInUse) {
		t.Error("a lease refusal matches ErrInUse")
	}
	if le.Holder == nil || le.Holder.Host != alpha.host || le.Home != home {
		t.Errorf("refusal %+v", le)
	}
	for _, want := range []string{`"alpha.example"`, "-take-lease", home} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %s: %v", want, err)
		}
	}
	if after := leaseBytes(t, home); string(after) != string(before) {
		t.Errorf("a refused host changed the lease:\n%s\n%s", before, after)
	}

	// With no override named, the refusal still says there is one.
	if _, err := Lock(context.Background(), home, Options{}); !errors.Is(err, ErrLeased) || !strings.Contains(err.Error(), "the option that takes the lease") {
		t.Errorf("refusal with no override named: %v", err)
	}

	// The refusal released the flock: the override gets through, the lease
	// moves, and the first host is now the one refused.
	mustLock(t, home, Options{TakeLease: true})()
	if l, err := ReadLease(home); err != nil || l.Host != beta.host || l.Machine != beta.machine {
		t.Fatalf("lease after the take: %+v %v", l, err)
	}
	mustLock(t, home, Options{})()
	as(t, alpha)
	if _, err := Lock(context.Background(), home, Options{}); !errors.Is(err, ErrLeased) {
		t.Errorf("the first host after the lease moved: %v, want ErrLeased", err)
	}
	noTemps(t, home)
}

// TestLeaseHostIdentity is which leases a host takes for its own.
func TestLeaseHostIdentity(t *testing.T) {
	for _, tc := range []struct {
		name       string
		held, mine identity
		same       bool
	}{
		{"renamed host, same machine", alpha, identity{host: "renamed.example", machine: alpha.machine, boot: alpha.boot}, true},
		{"same name, another machine", alpha, identity{host: alpha.host, machine: beta.machine, boot: beta.boot}, false},
		{"no machine id on either, same name", identity{host: "gamma.example"}, identity{host: "gamma.example"}, true},
		{"no machine id on either, other name", identity{host: "gamma.example"}, identity{host: "delta.example"}, false},
		{"machine id on one side only, same name", alpha, identity{host: alpha.host}, true},
		{"machine id on one side only, other name", alpha, identity{host: "delta.example"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			as(t, tc.held)
			mustLock(t, home, Options{})()
			as(t, tc.mine)
			unlock, err := Lock(context.Background(), home, Options{})
			if tc.same {
				if err != nil {
					t.Fatalf("refused its own home: %v", err)
				}
				unlock()
				if l, _ := ReadLease(home); l.Host != tc.mine.host || l.Machine != tc.mine.machine {
					t.Errorf("lease not refreshed: %+v", l)
				}
				return
			}
			if !errors.Is(err, ErrLeased) {
				t.Fatalf("took another host's home: %v", err)
			}
		})
	}
}

func TestLeaseUnreadable(t *testing.T) {
	good := `{"v":1,"host":"alpha.example","since":"2026-01-02T03:04:05Z"}`
	if l, why := parseLease([]byte(good)); why != "" || l.Host != "alpha.example" {
		t.Fatalf("the well-formed lease: %+v %q", l, why)
	}
	for name, body := range map[string]string{
		"empty":            "",
		"blank":            "\n",
		"cut":              `{"v":1,"host":"alpha.ex`,
		"not json":         "alpha.example\n",
		"two values":       good + good,
		"version 0":        `{"host":"alpha.example"}`,
		"a later version":  `{"v":2,"host":"alpha.example"}`,
		"no host":          `{"v":1}`,
		"host with escape": `{"v":1,"host":"a\u001b[31mb"}`,
		"host with space":  `{"v":1,"host":"a b"}`,
		"long host":        `{"v":1,"host":"` + strings.Repeat("a", 256) + `"}`,
		"machine not hex":  `{"v":1,"host":"alpha.example","machine":"zz"}`,
		"boot short":       `{"v":1,"host":"alpha.example","boot":"00ff"}`,
		"wrong type":       `{"v":"1","host":"alpha.example"}`,
		"too large":        good + strings.Repeat(" ", maxLease),
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			as(t, alpha)
			path := filepath.Join(home, LeaseFile)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Lock(context.Background(), home, Options{Override: "APP_TAKE_LEASE=1"})
			var le *LeaseError
			if !errors.As(err, &le) || !errors.Is(err, ErrLeased) {
				t.Fatalf("Lock: %v, want a *LeaseError", err)
			}
			if le.Holder != nil || le.Unreadable == "" || !strings.Contains(err.Error(), "APP_TAKE_LEASE=1") || !strings.Contains(err.Error(), "cannot be read") {
				t.Errorf("refusal %+v: %v", le, err)
			}
			if strings.ContainsAny(err.Error(), "\x1b\n") {
				t.Errorf("the refusal carries the file's bytes: %q", err)
			}
			if b := leaseBytes(t, home); string(b) != body {
				t.Errorf("a refused lock changed the file")
			}
			if _, err := ReadLease(home); !errors.Is(err, ErrLeased) {
				t.Errorf("ReadLease: %v, want ErrLeased", err)
			}
			mustLock(t, home, Options{TakeLease: true})()
			if l, err := ReadLease(home); err != nil || l.Host != alpha.host {
				t.Errorf("lease after the take: %+v %v", l, err)
			}
			noTemps(t, home)
		})
	}
}

// TestLeaseUnwritable is a home the lease cannot be written in: the lock is
// refused and released, and nothing is left behind.
func TestLeaseUnwritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	home := t.TempDir()
	as(t, alpha)
	if err := os.WriteFile(filepath.Join(home, LockFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o700) })
	if _, err := Lock(context.Background(), home, Options{}); err == nil || errors.Is(err, ErrLeased) || errors.Is(err, ErrInUse) {
		t.Fatalf("Lock in a read-only home: %v, want the file system's error", err)
	}
	_ = os.Chmod(home, 0o700)
	mustLock(t, home, Options{})()
	noTemps(t, home)
}

// TestIdentify is this host as the package reads it: a name, and hashes
// that are not the identifiers they were made from.
func TestIdentify(t *testing.T) {
	me, err := identify()
	if err != nil {
		t.Skipf("this host has no usable name: %v", err)
	}
	if me.host == "" || !hashField(me.machine) || !hashField(me.boot) {
		t.Errorf("identity %+v", me)
	}
	again, _ := identify()
	if again != me {
		t.Errorf("identity changed between two reads: %+v, %+v", me, again)
	}
	for _, raw := range []string{machineID(), bootID()} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		for _, h := range []string{me.machine, me.boot} {
			if strings.Contains(raw, h) || strings.Contains(strings.ReplaceAll(raw, "-", ""), h) {
				t.Errorf("a lease field is part of a system identifier")
			}
		}
	}
	if digest("machine", "x") == digest("boot", "x") || digest("machine", "") != "" || digest("machine", " \n") != "" {
		t.Error("digest: labels must differ and nothing hashes to nothing")
	}

	// The real host, end to end.
	home := t.TempDir()
	mustLock(t, home, Options{})()
	mustLock(t, home, Options{})()
	if l, err := ReadLease(home); err != nil || l.Host != me.host || l.Machine != me.machine || l.Boot != me.boot {
		t.Errorf("lease %+v %v, want %+v", l, err, me)
	}
}
