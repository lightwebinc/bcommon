package door_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lightwebinc/bcommon/door"
)

// TestGrantsAcrossRestart: with a grants file, a restarted door answers the
// carrier it granted with the grant, not a refusal of a used stamp; without
// one, the sender must pay again. A grant whose period ended is not loaded,
// and a file that does not parse stops New.
func TestGrantsAcrossRestart(t *testing.T) {
	for _, kept := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "grants")
		var cfg door.Config
		r := newRig(t, 0, func(c *door.Config) {
			if kept {
				c.Grants = path
			}
			cfg = *c
		})
		sheet, proof, kid := r.sheet(1, 2, 290)
		k := r.minter.PubKey()
		kb := k.Compressed()
		if got := r.d.Object("p", kb, door.ObjectSheet, proof); got != door.StatusOK {
			t.Fatalf("Object: %#x", got)
		}
		A := topicOf(0xa)
		pa := r.stamp(sheet, kid, 0, 0xa, r.doorKey.PubKey(), k, 0)
		if got := r.d.Admit("p", kb, A, pa); got != door.StatusOK {
			t.Fatalf("stamp: %#x", got)
		}
		if err := r.d.GrantsErr(); err != nil {
			t.Fatal(err)
		}

		// The restart: the same record of stamps used, a new door.
		d2, err := door.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		// The sender hands its sheet over again, as a bridge does when the
		// edge starts a new session.
		if got := d2.Object("p", kb, door.ObjectSheet, proof); got != door.StatusOK {
			t.Fatalf("Object after a restart: %#x", got)
		}
		want := door.StatusOK
		if !kept {
			want = door.StatusProofRefused
		}
		if got := d2.Admit("p", kb, A, pa); got != want {
			t.Fatalf("kept=%v: the same carrier after a restart: %#x, want %#x", kept, got, want)
		}
		if !kept {
			continue
		}
		if got := d2.Admit("p", kb, A, nil); got != door.StatusOK || d2.Live("p") != 1 {
			t.Fatalf("a refresh after a restart: %#x, live %d", got, d2.Live("p"))
		}
		if got := d2.Admit("p", key(0x50).PubKey().Compressed(), A, nil); got != door.StatusProofRequired {
			t.Fatalf("a refresh under another key after a restart: %#x", got)
		}
		if got := d2.Admit("q", kb, A, pa); got != door.StatusProofRefused {
			t.Fatalf("the same carrier for another principal after a restart: %#x", got)
		}

		// Past the period, a restart loads nothing.
		r.clock = r.clock.Add(time.Hour)
		d3, err := door.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if d3.Live("p") != 0 {
			t.Fatalf("an ended grant loaded: live %d", d3.Live("p"))
		}

		if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := door.New(cfg); err == nil {
			t.Fatal("a grants file that does not parse was taken")
		}
	}
}

// TestGrantsSaveFailure: a grant that cannot be saved still holds, and the
// failure is heard.
func TestGrantsSaveFailure(t *testing.T) {
	var heard []error
	r := newRig(t, 0, func(c *door.Config) {
		c.Grants = filepath.Join(t.TempDir(), "no such dir", "grants")
		c.OnGrantsError = func(err error) { heard = append(heard, err) }
	})
	sheet, proof, kid := r.sheet(1, 1, 290)
	k := r.minter.PubKey()
	if got := r.d.Object("p", k.Compressed(), door.ObjectSheet, proof); got != door.StatusOK {
		t.Fatalf("Object: %#x", got)
	}
	if got := r.d.Admit("p", k.Compressed(), topicOf(0xa), r.stamp(sheet, kid, 0, 0xa, r.doorKey.PubKey(), k, 0)); got != door.StatusOK {
		t.Fatalf("stamp: %#x", got)
	}
	if len(heard) != 1 || r.d.GrantsErr() == nil || r.d.Live("p") != 1 {
		t.Fatalf("heard %v, GrantsErr %v, live %d", heard, r.d.GrantsErr(), r.d.Live("p"))
	}
}
