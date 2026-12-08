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
