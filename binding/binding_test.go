package binding

import (
	"errors"
	"strings"
	"testing"
)

const (
	site = "5d1c7f0a9b3e4c62a8d0f1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6"
	key  = "0295bf1c7842d14babf60daf2c733956c331f9dcb2c79e41f85fd1dda6a3fa4549"
)

func TestParseFormatRoundTrip(t *testing.T) {
	for _, c := range []struct {
		label  string
		values map[string]string
		text   string
	}{
		{"bweb", map[string]string{"site": site}, "v=bweb1 site=" + site},
		{"_bdns", map[string]string{"zone": strings.Repeat("a", 28), "key": key}, "v=bdns1 zone=" + strings.Repeat("a", 28) + " key=" + key},
		{"overlay", map[string]string{"service": "ls_bweb", "url": "https://api.example.com/overlay"}, "v=overlay1 service=ls_bweb url=https://api.example.com/overlay"},
		{"trust", map[string]string{"key": key, "name": "Example Co", "note": "Signs our releases"}, "v=trust1 key=" + key + " name=Example%20Co note=Signs%20our%20releases"},
		{"trust", map[string]string{"key": key, "name": "Café Ltd", "note": "Signs releases"}, "v=trust1 key=" + key + " name=Caf%C3%A9%20Ltd note=Signs%20releases"},
		{"trust", map[string]string{"key": key, "name": "Ex 50%", "note": `a "q";`, "icon": "https://example.com/i.png"}, "v=trust1 key=" + key + " name=Ex%2050%25 note=a%20%22q%22%3B icon=https://example.com/i.png"},
	} {
		got, err := Format(c.label, 1, c.values)
		if err != nil || got != c.text {
			t.Fatalf("Format(%s) = %q, %v; want %q", c.label, got, err, c.text)
		}
		b, err := Parse(got)
		if err != nil {
			t.Fatalf("Parse(%q): %v", got, err)
		}
		if b.Label != strings.TrimPrefix(c.label, "_") || b.Version != 1 || len(b.Values) != len(c.values) {
			t.Fatalf("Parse(%q) = %+v", got, b)
		}
		for k, v := range c.values {
			if b.Get(k) != v {
				t.Fatalf("Parse(%q).%s = %q, want %q", got, k, b.Get(k), v)
			}
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for _, c := range []struct {
		text string
		want error
	}{
		{"", ErrForm},
		{"site=" + site, ErrForm},
		{"v=bweb site=" + site, ErrForm},
		{"v=bweb01 site=" + site, ErrForm},
		{"v=bweb0 site=" + site, ErrForm},
		{"v=Bweb1 site=" + site, ErrForm},
		{"v=bweb1  site=" + site, ErrForm},
		{"v=bweb1 site=" + site + " ", ErrForm},
		{"v=bweb1 site=", ErrForm},
		{"v=bweb1 site", ErrForm},
		{"v=bmail1 to=x", ErrLabel},
		{"v=bweb2 site=" + site, ErrVersion},
		{"v=bweb1", ErrField},
		{"v=bweb1 site=" + site + " site=" + site, ErrField},
		{"v=bweb1 owner=x site=" + site, ErrField},
		{"v=bweb1 site=" + strings.ToUpper(site), ErrValue},
		{"v=bdns1 key=" + key + " zone=" + strings.Repeat("a", 28), ErrField},
		{"v=overlay1 service=tm_x url=http://example.com", ErrValue},
		{"v=overlay1 service=tm__x url=https://example.com", ErrValue},
		{"v=overlay1 service=tm_x url=https://example.com/?q", ErrValue},
		{"v=trust1 key=" + key + " name=Example note=hello%3bthere", ErrEscape},
		{"v=trust1 key=" + key + " name=Example note=hello%41there", ErrEscape},
		{"v=trust1 key=" + key + " name=Example note=hello%2", ErrEscape},
		{"v=trust1 key=" + key + " name=Example note=hello;x", ErrEscape},
		{"v=trust1 key=" + key + " name=Exa note=hello", ErrValue},
		{"v=trust1 key=" + key + " note=hello name=Example", ErrField},
		{"v=bweb1 site=" + site + strings.Repeat("x", 250), ErrLong},
		{"v=b2web1 site=" + site, ErrForm},
		{"v=trust1 key=" + key + " name=Example note=hello%E2%80%AEthere", ErrValue},
		{"v=trust1 key=" + key + " name=Example note=hello%E2%80%8Bthere", ErrValue},
		{"v=trust1 key=" + key + " name=Example note=hello%FFthere", ErrValue},
		{"v=trust1 key=" + key + " name=Example note=hello%07there", ErrValue},
	} {
		if _, err := Parse(c.text); !errors.Is(err, c.want) {
			t.Errorf("Parse(%q) = %v, want %v", c.text, err, c.want)
		}
	}
}

func TestFormatRefuses(t *testing.T) {
	if _, err := Format("bmail", 1, nil); !errors.Is(err, ErrLabel) {
		t.Fatal(err)
	}
	if _, err := Format("bweb", 2, nil); !errors.Is(err, ErrVersion) {
		t.Fatal(err)
	}
	if _, err := Format("bweb", 1, map[string]string{}); !errors.Is(err, ErrField) {
		t.Fatal(err)
	}
	if _, err := Format("bweb", 1, map[string]string{"site": site, "x": "y"}); !errors.Is(err, ErrField) {
		t.Fatal(err)
	}
	if _, err := Format("bweb", 1, map[string]string{"site": "zz"}); !errors.Is(err, ErrValue) {
		t.Fatal(err)
	}
}

func TestNames(t *testing.T) {
	for name, want := range map[string]bool{
		"_bweb.www": true, "_BWEB.www.example.com.": true, "_bdns.example.com": true,
		"_overlay": true, "_trust.x": true, "bweb.www": false, "_acme-challenge.www": false,
		"www._bweb": false, "": false, "_": false,
	} {
		if IsBindingName(name) != want {
			t.Errorf("IsBindingName(%q) = %v", name, !want)
		}
	}
	if Owner("bweb", "www") != "_bweb.www" || Owner("_bweb", "www") != "_bweb.www" {
		t.Fatal(Owner("bweb", "www"))
	}
	if len(Labels()) != len(registry) || !Registered("_overlay") || Registered("bmail") {
		t.Fatal("registry")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("v=bweb1 site=" + site)
	f.Add("v=trust1 key=" + key + " name=Ex%2050%25 note=hello%20there")
	f.Fuzz(func(t *testing.T, text string) {
		b, err := Parse(text)
		if err != nil {
			return
		}
		again, err := Format(b.Label, b.Version, b.Values)
		if err != nil || again != text {
			t.Fatalf("Parse(%q) re-formats to %q, %v", text, again, err)
		}
	})
}
