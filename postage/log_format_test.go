package postage_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/verify"
)

// TestLogBytes pins the file to beefcat's format: the magic, then one
// 72-byte record of outpoint, carrier and height big-endian.
func TestLogBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seen")
	l, err := postage.OpenLog(path)
	if err != nil {
		t.Fatal(err)
	}
	o := postage.NewOutpoint([32]byte{0x01}, 7)
	if err := l.Add(o, [32]byte{0x02}, 0x0a0b0c0d); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("BCSEEN\x01\n")
	want = append(want, 0x01)
	want = append(want, make([]byte, 31)...)
	want = append(want, 0, 0, 0, 7, 0x02)
	want = append(want, make([]byte, 31)...)
	want = append(want, 0x0a, 0x0b, 0x0c, 0x0d)
	if !bytes.Equal(got, want) {
		t.Fatalf("file\n%s\nwant\n%s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

// TestLogAcrossRestart: a stamp a door accepted is refused again after the
// door restarts on the same file.
func TestLogAcrossRestart(t *testing.T) {
	proof, p, tr := passing(t)
	path := filepath.Join(t.TempDir(), "seen")
	ctx := context.Background()
	for i, want := range []verify.Code{verify.Verified, verify.RefusedReplay} {
		l, err := postage.OpenLog(path)
		if err != nil {
			t.Fatal(err)
		}
		v := &postage.Verifier{Headers: tr, Policy: postage.Policy{Seen: l}}
		if _, code, why := v.Check(ctx, proof, p); code != want {
			t.Fatalf("run %d: %s (%s), want %s", i, code, why, want)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
