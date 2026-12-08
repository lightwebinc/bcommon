// Package denylist reads the one deny file a host's operator keeps: what the
// programs on that host refuse to hold, serve, advertise or render. A web
// node, a zone renderer and a storage provider each read the same file and
// each act on the kinds that are theirs, so an operator writes a refusal
// once.
//
// One entry a line, "kind:value". Blank lines are skipped, and so is
// everything from a # on. The kinds:
//
//	site:<id>      a site, by its identifier or its bucket's name
//	host:<name>    a front-door name
//	owner:<hex>    a key: everything that key owns or wrote
//	key:<hex>      the same entry by its other name: a reader that acts
//	               on either acts on both
//	root:<hex>     an object, by its closure root
//	sha256:<hex>   an object, by its content hash
//	origin:<hex>   a zone, by its origin's identifier
//	domain:<name>  a domain and every domain under it
//	h:<hex>        the SHA-256 of any other entry's text ("kind:value",
//	               lower case), so a list of the worst content can be
//	               shared without being a directory of it
//
// A reader names the kinds it acts on; an entry of another kind is another
// reader's and is passed over. A line that is not an entry of any kind is
// never dropped in silence: it is a problem of the list, reported once a
// load with its line number, and every other line applies.
//
// The file is read again when its time or size changes. A file that cannot
// be read leaves the last list in force: a deny list never fails open.
package denylist

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lightwebinc/bcommon/guard"
)

// Kinds are the kinds of entry, in the order the package documents them.
var Kinds = []string{"site", "host", "owner", "key", "root", "sha256", "origin", "domain", "h"}

// MaxLine bounds a line of the list: the longest entry is a domain's 253
// bytes and its kind.
const MaxLine = 1024

// MaxName bounds a name: a DNS name's 253 bytes.
const MaxName = 253

// ErrEntry is a line that is not an entry.
var ErrEntry = errors.New("denylist: not an entry")

var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// name reports a lower-case DNS name in dotted form: letter-digit-hyphen
// labels, 253 bytes at most, no trailing dot.
func name(s string) bool {
	if s == "" || len(s) > MaxName {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}

// Parse reads one line of a list: the kind and the value of its entry in
// lower case, both empty for a line with no entry, or ErrEntry with why.
// The value is in the form Normal gives, the one form a check is made by.
func Parse(line string) (kind, value string, err error) {
	// No value of any kind holds a #: everything from one on is a comment.
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return "", "", nil
	}
	kind, value, ok := strings.Cut(line, ":")
	value = strings.TrimSpace(value)
	if !ok || value == "" {
		return "", "", fmt.Errorf("%w: not kind:value", ErrEntry)
	}
	switch kind {
	case "root", "sha256", "origin", "h":
		if b, err := hex.DecodeString(value); err != nil || len(b) != 32 {
			return "", "", fmt.Errorf("%w: %s: is 64 hexadecimal digits", ErrEntry, kind)
		}
	case "owner", "key":
		if _, err := guard.ParsePubKeyHex(value); err != nil {
			return "", "", fmt.Errorf("%w: %s: is a compressed public key, 66 hexadecimal digits", ErrEntry, kind)
		}
	case "domain":
		value = Normal(kind, value)
		if !name(value) {
			return "", "", fmt.Errorf("%w: domain: is a DNS name", ErrEntry)
		}
	case "host":
		// A front door is asked for by a name or, on a host with none,
		// by its address.
		value = Normal(kind, value)
		if _, err := netip.ParseAddr(value); err != nil && !name(value) {
			return "", "", fmt.Errorf("%w: host: is a DNS name or an address", ErrEntry)
		}
	case "site":
		// A site's identifier (64 hexadecimal digits) or its bucket's name.
		if len(value) > MaxName || strings.ContainsAny(value, " \t") {
			return "", "", fmt.Errorf("%w: site: is an identifier or a bucket's name", ErrEntry)
		}
	default:
		return "", "", fmt.Errorf("%w: kind %q is not one of %s", ErrEntry, kind, strings.Join(Kinds, ", "))
	}
	return kind, value, nil
}

// Normal is a value in the one form an entry holds it and a check is made
// by: lower case, a name without its trailing dot, an address without
// brackets and in its shortest spelling. A port is not part of a host: the
// caller takes it off.
func Normal(kind, value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch kind {
	case "domain":
		value = strings.TrimSuffix(value, ".")
	case "host":
		value = strings.TrimSuffix(value, ".")
		if a, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
			value = a.Unmap().String()
		}
	}
	return value
}

// alias is the other name of a kind that has two: an owner: entry and a
// key: entry name the same key.
func alias(kind string) string {
	switch kind {
	case "owner":
		return "key"
	case "key":
		return "owner"
	}
	return ""
}

// Hashed is the h: form of an entry: the SHA-256 of "kind:value" in lower
// case.
func Hashed(kind, value string) string {
	h := sha256.Sum256([]byte(kind + ":" + strings.ToLower(value)))
	return "h:" + hex.EncodeToString(h[:])
}

// Options say how one reader reads the file.
type Options struct {
	// Acts are the kinds this reader acts on, "h" among them when it
	// matches hashed entries. Entries of every other kind are passed over.
	// Empty is every kind.
	Acts []string
	// Check is a further rule of the reader for an entry it acts on: an
	// error makes the line a problem of the list.
	Check func(kind, value string) error
}

// List is a deny file as last read. Its methods are safe for concurrent
// use, and a nil List denies nothing.
type List struct {
	path string
	opts Options

	mu sync.RWMutex
	// set holds the entries this reader acts on, "kind:value".
	set map[string]bool
	// hashed is whether the list has h: entries: each check also hashes.
	hashed bool
	at     time.Time
	size   int64
	// gen counts the loads. problems are the lines of the list in force
	// that are not entries, or why the file could not be read at the last
	// try; fresh is whether Report has not yet returned them.
	gen      uint64
	problems []string
	fresh    bool
}

// Open reads a deny list. An empty path is a list that denies nothing. A
// file that cannot be read is an error; a line that is not an entry is a
// problem of the list.
func Open(path string, opts Options) (*List, error) {
	l := &List{path: path, opts: opts, set: map[string]bool{}}
	if path == "" {
		return l, nil
	}
	return l, l.load()
}

func (l *List) acts(kind string) bool {
	return len(l.opts.Acts) == 0 || slices.Contains(l.opts.Acts, kind) ||
		(alias(kind) != "" && slices.Contains(l.opts.Acts, alias(kind)))
}

func (l *List) load() error {
	f, err := os.Open(l.path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	set := map[string]bool{}
	hashed := false
	var problems []string
	r := bufio.NewReaderSize(f, MaxLine)
	for n := 1; ; n++ {
		raw, err := r.ReadSlice('\n')
		line := string(raw)
		if errors.Is(err, bufio.ErrBufferFull) {
			// Over the bound: the rest of the line is passed over.
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			problems = append(problems, fmt.Sprintf("line %d: longer than %d bytes", n, MaxLine))
			line = ""
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		kind, value, perr := Parse(line)
		if perr == nil && kind != "" && l.acts(kind) && l.opts.Check != nil {
			perr = l.opts.Check(kind, value)
		}
		switch {
		case perr != nil:
			problems = append(problems, fmt.Sprintf("line %d: %s", n, strings.TrimPrefix(perr.Error(), ErrEntry.Error()+": ")))
		case kind != "" && l.acts(kind):
			set[kind+":"+value] = true
			hashed = hashed || kind == "h"
		}
		if err != nil {
			break
		}
	}
	l.mu.Lock()
	l.set, l.hashed, l.at, l.size, l.problems, l.fresh = set, hashed, info.ModTime(), info.Size(), problems, true
	l.gen++
	l.mu.Unlock()
	return nil
}

// Refresh loads the file again when its time or size changed. A file that
// cannot be read leaves the last list in force, with that as its one
// problem.
func (l *List) Refresh() {
	if l == nil || l.path == "" {
		return
	}
	info, err := os.Stat(l.path)
	if err == nil {
		l.mu.RLock()
		same := info.ModTime().Equal(l.at) && info.Size() == l.size
		l.mu.RUnlock()
		if same {
			return
		}
		err = l.load()
	}
	if err != nil {
		why := "the list cannot be read, and the last one read stays in force: " + err.Error()
		l.mu.Lock()
		if len(l.problems) != 1 || l.problems[0] != why {
			l.problems, l.fresh = []string{why}, true
			l.at, l.size = time.Time{}, -1 // read again when it can be
		}
		l.mu.Unlock()
	}
}

// Path is the file the list is read from, empty for a list with none.
func (l *List) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Problems is how many lines of the list in force are not entries, or 1
// when the file could not be read.
func (l *List) Problems() int {
	if l == nil {
		return 0
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.problems)
}

// Report returns the problems once for each load: nil until the list is
// read again.
func (l *List) Report() []string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.fresh {
		return nil
	}
	l.fresh = false
	return slices.Clone(l.problems)
}

// Generation counts the times the file was read: it changes when the list
// may have.
func (l *List) Generation() uint64 {
	if l == nil {
		return 0
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.gen
}

// Empty reports a list with no entry this reader acts on.
func (l *List) Empty() bool {
	if l == nil {
		return true
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.set) == 0
}

// Match reports whether kind:value is on the list, by its entry or by its
// h: form; value is taken in any spelling Normal reads. A key is matched
// under both of its names. by is the kind asked ("h" for a hashed entry)
// and entry the entry as the list holds it; both are empty when nothing
// matched.
func (l *List) Match(kind, value string) (by, entry string) {
	if l == nil {
		return "", ""
	}
	value = Normal(kind, value)
	if value == "" {
		return "", ""
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, k := range []string{kind, alias(kind)} {
		if k == "" {
			continue
		}
		if e := k + ":" + value; l.set[e] {
			return kind, e
		}
		if l.hashed {
			if h := Hashed(k, value); l.set[h] {
				return "h", h
			}
		}
	}
	return "", ""
}

// Has reports whether kind:value is on the list, by its entry or by its h:
// form.
func (l *List) Has(kind, value string) bool {
	by, _ := l.Match(kind, value)
	return by != ""
}

// HasKey reports whether a key is on the list, as owner: or as key:.
func (l *List) HasKey(key string) bool { return l.Has("owner", key) }

// HasDomain reports whether domain, or a domain it is under, is on the
// list.
func (l *List) HasDomain(domain string) bool {
	domain = Normal("domain", domain)
	for domain != "" {
		if l.Has("domain", domain) {
			return true
		}
		_, rest, ok := strings.Cut(domain, ".")
		if !ok {
			break
		}
		domain = rest
	}
	return false
}
