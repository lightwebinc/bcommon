// Package binding is the one text form every service under a domain name
// is bound in, and the registry of the labels that use it (docs/bindings.md).
//
// A binding is a DNS text record at _<label>.<name> in a zone's record set:
//
//	_bweb.www TXT "v=bweb1 site=<64 hex>"
//
// The text starts with v=<label><version>, then the label's fields as
// field=value pairs in the registry's order, one space between. A value is
// printable ASCII with no space, quote, backslash or percent sign of its
// own; anything else is written as %XX, upper-case hexadecimal (Escape).
//
// The registry is the list of labels. A zone's guard protects every
// registered label (bdns), so that a change of any binding needs the
// guard's second key. The text form and the labels are frozen when an
// application first publishes a binding of that label on a chain that is
// kept.
package binding

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxText is the most bytes a binding's text may hold: one DNS character
// string.
const MaxText = 255

// Errors, each a reason a text is not a binding of the registry.
var (
	ErrForm    = errors.New("binding: not v=<label><version> then field=value pairs, one space between")
	ErrLabel   = errors.New("binding: label not registered")
	ErrVersion = errors.New("binding: version not registered for the label")
	ErrField   = errors.New("binding: fields not the label's, in its order")
	ErrValue   = errors.New("binding: a value breaks its field's rule")
	ErrEscape  = errors.New("binding: a value's escape is not %XX in upper-case hexadecimal of a byte that needs it")
	ErrLong    = errors.New("binding: text longer than 255 bytes")
)

// Field is one field of a label's text.
type Field struct {
	Name     string
	Optional bool
	// Rule says what the value is, for the registry's table.
	Rule string
	// Valid checks the value, unescaped.
	Valid func(string) bool
}

// Label is one row of the registry.
type Label struct {
	// Name is the label without its underscore: "bweb" for _bweb.
	Name    string
	Version uint
	Fields  []Field
	// RendersTo is what a binding of the label becomes.
	RendersTo string
	// Spec is the specification that owns the label's meaning.
	Spec string
}

var (
	hex64    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hexKey   = regexp.MustCompile(`^0[23][0-9a-f]{64}$`)
	letters  = regexp.MustCompile(`^[a-z]{28}$`)
	service  = regexp.MustCompile(`^(tm|ls)_[a-z]+(_[a-z]+)*$`)
	dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// labelName is a registered label: 1 to 15 lower-case letters. No
	// digit, so the version after it in v=<label><version> is unambiguous.
	labelName = regexp.MustCompile(`^[a-z]{1,15}$`)
)

// host is a lower-case domain name in dotted form, at least two labels, no
// trailing dot, the last label not all digits.
func host(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	ls := strings.Split(s, ".")
	if len(ls) < 2 {
		return false
	}
	for _, l := range ls {
		if !dnsLabel.MatchString(l) {
			return false
		}
	}
	return strings.Trim(ls[len(ls)-1], "0123456789") != ""
}

// between is free text of lo to hi characters: valid UTF-8 with no
// control (Cc), format (Cf) or bidirectional control character, so a
// value cannot hide or reorder what a reader is shown.
func between(lo, hi int) func(string) bool {
	return func(s string) bool {
		if !utf8.ValidString(s) {
			return false
		}
		n := utf8.RuneCountInString(s)
		return n >= lo && n <= hi && plainText(s)
	}
}

func plainText(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Bidi_Control, r) {
			return false
		}
	}
	return true
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func httpsURL(s string) bool {
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok || len(s) > 200 {
		return false
	}
	h, _, _ := strings.Cut(rest, "/")
	return host(h) && printable(s) && !strings.ContainsAny(s, "?#")
}

// registry is the list, in the order docs/bindings.md gives it. A label
// keeps its row forever; a new version of a label is a new row.
var registry = []Label{
	{
		Name: "bdns", Version: 1,
		Fields: []Field{
			{Name: "zone", Rule: "the origin's 28 lower-case letters", Valid: letters.MatchString},
			{Name: "key", Rule: "its genesis key, 66 lower-case hexadecimal digits", Valid: hexKey.MatchString},
		},
		RendersTo: "DNS text: the control proof of an origin",
		Spec:      "bdns docs/spec.md section 11",
	},
	{
		Name: "bweb", Version: 1,
		Fields: []Field{
			{Name: "site", Rule: "the site id, 64 lower-case hexadecimal digits", Valid: hex64.MatchString},
		},
		RendersTo: "DNS text: the site a name serves",
		Spec:      "bdns docs/spec.md section 11; bweb docs/spec.md",
	},
	{
		Name: "overlay", Version: 1,
		Fields: []Field{
			{Name: "service", Rule: "a BRC-22 topic manager or BRC-24 lookup service name, tm_ or ls_ then BRC-87 letters and single underscores", Valid: func(s string) bool { return len(s) <= 50 && service.MatchString(s) }},
			{Name: "url", Rule: "the https base URL that serves it, at most 200 bytes, no query or fragment", Valid: httpsURL},
		},
		RendersTo: "manifest: metanet.overlays[service] = url (BRC-180)",
		Spec:      "bcommon docs/bindings.md",
	},
	{
		Name: "trust", Version: 1,
		Fields: []Field{
			{Name: "key", Rule: "a compressed secp256k1 public key, 66 lower-case hexadecimal digits", Valid: hexKey.MatchString},
			{Name: "name", Rule: "5 to 30 characters", Valid: between(5, 30)},
			{Name: "note", Rule: "5 to 50 characters", Valid: between(5, 50)},
			{Name: "icon", Optional: true, Rule: "an https image URL, at most 200 bytes", Valid: httpsURL},
		},
		RendersTo: "manifest: metanet.trust (BRC-68), only where the owner writes it",
		Spec:      "bcommon docs/bindings.md",
	},
}

func init() {
	seen := map[string]bool{}
	for _, l := range registry {
		k := l.Name + strconv.FormatUint(uint64(l.Version), 10)
		if !labelName.MatchString(l.Name) || seen[k] || l.Version == 0 {
			panic("binding: registry row " + k)
		}
		seen[k] = true
	}
}

// Labels is a copy of the registry.
func Labels() []Label { return append([]Label(nil), registry...) }

// Lookup is the row of a label and version. The label is given with or
// without its underscore.
func Lookup(label string, version uint) (Label, bool) {
	label = strings.TrimPrefix(label, "_")
	for _, l := range registry {
		if l.Name == label && l.Version == version {
			return l, true
		}
	}
	return Label{}, false
}

// Registered reports a registered label, of any version, given with or
// without its underscore.
func Registered(label string) bool {
	label = strings.TrimPrefix(label, "_")
	for _, l := range registry {
		if l.Name == label {
			return true
		}
	}
	return false
}

// IsBindingName reports a domain name, relative or absolute, whose first
// label is _<label> of a registered label: a name a zone's guard protects.
// The comparison ignores case, as DNS does.
func IsBindingName(name string) bool {
	first, _, _ := strings.Cut(name, ".")
	first = strings.ToLower(first)
	return strings.HasPrefix(first, "_") && Registered(first)
}

// Binding is one parsed binding.
type Binding struct {
	Label   string
	Version uint
	// Values holds each field's value, unescaped, by name. An optional
	// field left out is absent.
	Values map[string]string
}

// Get is a field's value, or "".
func (b *Binding) Get(field string) string { return b.Values[field] }

// Owner is the name a binding of the label stands at under name: _<label>.<name>.
func Owner(label, name string) string {
	return "_" + strings.TrimPrefix(label, "_") + "." + name
}

// Format writes a binding of a registered label and version from its
// values, refusing what Parse refuses.
func Format(label string, version uint, values map[string]string) (string, error) {
	row, ok := Lookup(label, version)
	if !ok {
		if Registered(label) {
			return "", ErrVersion
		}
		return "", ErrLabel
	}
	var b strings.Builder
	b.WriteString("v=" + row.Name + strconv.FormatUint(uint64(version), 10))
	used := 0
	for _, f := range row.Fields {
		v, ok := values[f.Name]
		if !ok {
			if f.Optional {
				continue
			}
			return "", fmt.Errorf("%w: %s missing", ErrField, f.Name)
		}
		used++
		if !f.Valid(v) {
			return "", fmt.Errorf("%w: %s", ErrValue, f.Name)
		}
		b.WriteString(" " + f.Name + "=" + Escape(v))
	}
	if used != len(values) {
		return "", fmt.Errorf("%w: a value for no field of the label", ErrField)
	}
	if b.Len() > MaxText {
		return "", ErrLong
	}
	return b.String(), nil
}

// Parse reads a binding's text, the TXT record's one character string
// without its quotes. It refuses a text of an unregistered label or
// version, fields out of the label's order, unknown or repeated, a value
// that breaks its rule and an escape that is not the one Escape writes, so
// one binding has one text.
func Parse(text string) (*Binding, error) {
	if len(text) > MaxText {
		return nil, ErrLong
	}
	parts := strings.Split(text, " ")
	tag, ok := strings.CutPrefix(parts[0], "v=")
	if !ok {
		return nil, ErrForm
	}
	i := strings.IndexAny(tag, "0123456789")
	if i <= 0 || tag[i] == '0' {
		return nil, ErrForm
	}
	label := tag[:i]
	ver, err := strconv.ParseUint(tag[i:], 10, 32)
	if err != nil || !labelName.MatchString(label) {
		return nil, ErrForm
	}
	row, ok := Lookup(label, uint(ver))
	if !ok {
		if Registered(label) {
			return nil, ErrVersion
		}
		return nil, ErrLabel
	}
	b := &Binding{Label: label, Version: uint(ver), Values: map[string]string{}}
	fi := 0
	for _, p := range parts[1:] {
		name, raw, ok := strings.Cut(p, "=")
		if !ok || name == "" || raw == "" {
			return nil, ErrForm
		}
		for fi < len(row.Fields) && row.Fields[fi].Name != name {
			if !row.Fields[fi].Optional {
				return nil, fmt.Errorf("%w: %s missing", ErrField, row.Fields[fi].Name)
			}
			fi++
		}
		if fi == len(row.Fields) {
			return nil, fmt.Errorf("%w: %s", ErrField, name)
		}
		v, err := Unescape(raw)
		if err != nil {
			return nil, err
		}
		if !row.Fields[fi].Valid(v) {
			return nil, fmt.Errorf("%w: %s", ErrValue, name)
		}
		b.Values[name] = v
		fi++
	}
	for ; fi < len(row.Fields); fi++ {
		if !row.Fields[fi].Optional {
			return nil, fmt.Errorf("%w: %s missing", ErrField, row.Fields[fi].Name)
		}
	}
	return b, nil
}

// needsEscape is a byte a value never holds as itself.
func needsEscape(c byte) bool {
	return c <= ' ' || c >= 0x7f || c == '"' || c == '\\' || c == '%' || c == ';'
}

// Escape writes a value with every byte that needs it as %XX.
func Escape(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if needsEscape(c) {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Unescape reverses Escape, refusing any other spelling: a byte that needs
// an escape written as itself, an escape of a byte that needs none, and
// lower-case hexadecimal.
func Unescape(raw string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '%' {
			if needsEscape(c) {
				return "", ErrEscape
			}
			b.WriteByte(c)
			continue
		}
		if i+2 > len(raw)-1 {
			return "", ErrEscape
		}
		h := raw[i+1 : i+3]
		if strings.ToUpper(h) != h {
			return "", ErrEscape
		}
		n, err := strconv.ParseUint(h, 16, 8)
		if err != nil || !needsEscape(byte(n)) {
			return "", ErrEscape
		}
		b.WriteByte(byte(n))
		i += 2
	}
	return b.String(), nil
}
