package denylist

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	hex32 = "87610e722b958af4eaf2c697a4b2088ec51c6a52e9b626852410ea1492e8b255"
	// The generator point: a key that parses.
	key33 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestParse(t *testing.T) {
	good := []struct{ line, kind, value string }{
		{"", "", ""},
		{"   # a comment", "", ""},
		{"root:" + hex32, "root", hex32},
		{"  SHA256:" + strings.ToUpper(hex32) + "  # why", "sha256", hex32},
		{"origin:" + hex32, "origin", hex32},
		{"h:" + hex32, "h", hex32},
		{"owner:" + key33, "owner", key33},
		{"key: " + key33, "key", key33},
		{"domain:Example.COM.", "domain", "example.com"},
		{"host:www.example.com", "host", "www.example.com"},
		{"host:localhost", "host", "localhost"},
		{"host:192.0.2.7", "host", "192.0.2.7"},
		{"host:[2001:DB8::1]", "host", "2001:db8::1"},
		{"host:2001:0db8:0::0001", "host", "2001:db8::1"},
		{"host:::ffff:192.0.2.7", "host", "192.0.2.7"},
		{"site:" + hex32, "site", hex32},
		{"site:my-bucket", "site", "my-bucket"},
	}
	for _, c := range good {
		kind, value, err := Parse(c.line)
		if err != nil || kind != c.kind || value != c.value {
			t.Errorf("Parse(%q) = %q %q %v, want %q %q", c.line, kind, value, err, c.kind, c.value)
		}
	}
	bad := []string{
		"no colon",
		"root:",
		"root:abcd",
		"sha256:" + hex32 + "00",
		"owner:" + hex32,
		"owner:04" + key33[2:],
		"key:02" + strings.Repeat("ff", 32), // x is not below the field prime
		"domain:exa mple.com",
		"domain:-bad.example.com",
		"domain:" + strings.Repeat("a", 64) + ".com",
		"host:not_a_name",
		"site:two words",
		"site:" + strings.Repeat("a", MaxName+1),
		"zone:example.com",
	}
	for _, line := range bad {
		if kind, value, err := Parse(line); !errors.Is(err, ErrEntry) {
			t.Errorf("Parse(%q) = %q %q %v, want ErrEntry", line, kind, value, err)
		}
	}
}

func TestNoPathDeniesNothing(t *testing.T) {
	l, err := Open("", Options{})
	if err != nil || !l.Empty() || l.Has("root", hex32) || l.Problems() != 0 || l.Path() != "" {
		t.Fatalf("an empty path: %v", err)
	}
	l.Refresh()
	var none *List
	none.Refresh()
	if !none.Empty() || none.Has("root", hex32) || none.HasDomain("example.com") || none.Report() != nil || none.Generation() != 0 || none.Problems() != 0 {
		t.Fatal("a nil list denies nothing")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "absent"), Options{}); err == nil {
		t.Fatal("a file that cannot be read is an error at open")
	}
}

func TestAReaderActsOnItsKinds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deny.txt")
	hashed := Hashed("sha256", hex32)
	write(t, path, strings.Join([]string{
		"# the list",
		"root:" + hex32,
		"owner:" + key33,
		"domain:example.com",
		"site:shop",
		hashed,
		"zone:nothing",                  // line 7: no such kind
		"root:short",                    // line 8: not a root
		strings.Repeat("x", MaxLine+10), // line 9: too long
		"host:www.example.net",
	}, "\n"))

	all, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"root", hex32}, {"owner", key33}, {"site", "SHOP"}, {"host", "www.example.net"}, {"sha256", hex32}} {
		if !all.Has(c[0], c[1]) {
			t.Errorf("every kind: %s:%s is not on the list", c[0], c[1])
		}
	}
	if by, entry := all.Match("sha256", hex32); by != "h" || entry != hashed {
		t.Errorf("a hashed match: %q %q", by, entry)
	}
	if by, entry := all.Match("root", strings.ToUpper(hex32)); by != "root" || entry != "root:"+hex32 {
		t.Errorf("a plain match: %q %q", by, entry)
	}
	if !all.HasKey(key33) || !all.HasDomain("a.b.Example.com.") || all.HasDomain("example.org") || all.HasDomain("notexample.com") {
		t.Error("keys and domains")
	}
	if all.Has("root", "") || all.Has("origin", hex32) {
		t.Error("what is not on the list is not denied")
	}
	problems := all.Report()
	if len(problems) != 3 || all.Problems() != 3 || all.Report() != nil {
		t.Fatalf("problems: %q", problems)
	}
	for i, want := range []string{"line 7: kind", "line 8: root: is 64", "line 9: longer than"} {
		if !strings.HasPrefix(problems[i], want) {
			t.Errorf("problem %d: %q, want it to start %q", i, problems[i], want)
		}
	}

	// A provider's reading: content and writers, and nothing of a site's.
	some, err := Open(path, Options{Acts: []string{"root", "sha256", "owner", "h"}})
	if err != nil {
		t.Fatal(err)
	}
	if !some.Has("root", hex32) || !some.Has("sha256", hex32) || some.Has("site", "shop") || some.HasDomain("example.com") {
		t.Error("a reader acts on its kinds alone")
	}
	if some.Problems() != 3 {
		t.Errorf("a line that is no reader's entry is a problem to each: %d", some.Problems())
	}

	// A reader's own rule makes a problem of an entry it acts on, and
	// leaves another reader's alone.
	strict, err := Open(path, Options{Acts: []string{"owner", "domain"}, Check: func(kind, value string) error {
		if kind == "owner" || kind == "site" {
			return errors.New("refused by the reader")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if strict.HasKey(key33) || !strict.HasDomain("example.com") || strict.Problems() != 4 {
		t.Errorf("a reader's rule: %d problem(s)", strict.Problems())
	}

	// Without h among its kinds a reader matches no hashed entry.
	plain, err := Open(path, Options{Acts: []string{"sha256"}})
	if err != nil || plain.Has("sha256", hex32) || !plain.Empty() {
		t.Errorf("no h: %v", err)
	}
}

func TestRefreshNeverFailsOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deny.txt")
	write(t, path, "root:"+hex32+"\n")
	l, err := Open(path, Options{})
	if err != nil || l.Generation() != 1 {
		t.Fatal(err)
	}
	l.Refresh()
	if l.Generation() != 1 {
		t.Fatal("an unchanged file is not read again")
	}

	write(t, path, "root:"+hex32+"\nsite:shop\n")
	l.Refresh()
	if l.Generation() != 2 || !l.Has("site", "shop") {
		t.Fatal("a changed file is read again")
	}
	_ = l.Report()

	// Same size, a later time.
	write(t, path, "root:"+hex32+"\nsite:shoe\n")
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	l.Refresh()
	if !l.Has("site", "shoe") || l.Has("site", "shop") {
		t.Fatal("a file of the same size and a new time is read again")
	}

	if err := os.Rename(path, path+".away"); err != nil {
		t.Fatal(err)
	}
	l.Refresh()
	if !l.Has("root", hex32) || l.Problems() != 1 {
		t.Fatalf("a list that cannot be read stays in force, with one problem: %d", l.Problems())
	}
	if p := l.Report(); len(p) != 1 || !strings.Contains(p[0], "stays in force") {
		t.Fatalf("the problem: %q", p)
	}
	l.Refresh()
	if l.Report() != nil {
		t.Fatal("the same failure is reported once")
	}

	if err := os.Rename(path+".away", path); err != nil {
		t.Fatal(err)
	}
	l.Refresh()
	if l.Problems() != 0 || !l.Has("site", "shoe") {
		t.Fatal("a list that can be read again is")
	}
}

// An entry and a check meet in one form, whatever the spelling of either.
func TestACheckIsMadeInTheEntrysForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deny.txt")
	write(t, path, strings.Join([]string{
		"host:WWW.Example.com.",
		"host:[2001:db8::1]",
		"host:192.0.2.7",
		"domain:Example.ORG.",
		Hashed("host", "hidden.example.net"),
	}, "\n"))
	l, err := Open(path, Options{})
	if err != nil || l.Problems() != 0 {
		t.Fatalf("%v, %d problem(s)", err, l.Problems())
	}
	for _, host := range []string{"www.example.com", "WWW.EXAMPLE.COM.", "2001:db8::1", "[2001:DB8:0::1]", "192.0.2.7", "::ffff:192.0.2.7", "Hidden.Example.NET."} {
		if !l.Has("host", host) {
			t.Errorf("host %q is not refused", host)
		}
	}
	if l.Has("host", "www.example.com:8480") {
		t.Error("a port is the caller's to take off")
	}
	if !l.Has("domain", "example.org.") || !l.HasDomain("A.example.org.") {
		t.Error("a domain with its trailing dot")
	}
}

// owner: and key: are one entry under two names: a reader that acts on
// either is refused by both.
func TestAKeyHasTwoNames(t *testing.T) {
	other := "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	third := "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
	path := filepath.Join(t.TempDir(), "deny.txt")
	write(t, path, "key:"+key33+"\nowner:"+other+"\n"+Hashed("key", third)+"\n")
	for _, acts := range [][]string{nil, {"owner", "h"}, {"key", "h"}} {
		l, err := Open(path, Options{Acts: acts})
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{key33, other, third} {
			if !l.Has("owner", k) || !l.Has("key", strings.ToUpper(k)) || !l.HasKey(k) {
				t.Errorf("acts %v: key %s is not refused under both names", acts, k[:8])
			}
		}
		if by, entry := l.Match("owner", key33); by != "owner" || entry != "key:"+key33 {
			t.Errorf("acts %v: by %q entry %q, want the kind asked and the line's entry", acts, by, entry)
		}
		if by, _ := l.Match("owner", third); by != "h" {
			t.Errorf("acts %v: a hashed key under its other name: by %q", acts, by)
		}
	}
	none, err := Open(path, Options{Acts: []string{"root"}})
	if err != nil || none.HasKey(key33) || !none.Empty() {
		t.Errorf("a reader of neither name: %v", err)
	}
}
