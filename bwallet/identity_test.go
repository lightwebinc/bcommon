package bwallet

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func TestSuccessorSharesThePool(t *testing.T) {
	dir := t.TempDir()
	primary, err := Create(dir, testProfile)
	if err != nil {
		t.Fatal(err)
	}
	succPath := filepath.Join(dir, "successor.json")
	pub, err := NewIdentityFile(succPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewIdentityFile(succPath); err == nil {
		t.Fatal("overwrote an identity file")
	}
	succ, err := OpenIdentity(succPath, primary.Pool, testProfile)
	if err != nil {
		t.Fatal(err)
	}
	if !succ.IdentityKey().IsEqual(pub) || succ.IdentityKey().IsEqual(primary.IdentityKey()) {
		t.Fatal("successor identity is not the one written, or equals the primary")
	}
	if succ.Pool != primary.Pool {
		t.Fatal("successor must share the primary's pool")
	}
	// Different roots derive different fund scripts, which is what decides
	// who may spend a given pool output.
	a, _ := primary.FundScript()
	b, _ := succ.FundScript()
	if a.Equals(b) {
		t.Fatal("two identities derived one fund script")
	}
}

// A wallet over a key in memory is that key's identity, shares the pool,
// writes nothing to the home, and signs and derives as a Signer.
func TestFromKey(t *testing.T) {
	dir := t.TempDir()
	primary, err := Create(dir, testProfile)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	w, err := FromKey(key, primary.Pool, testProfile)
	if err != nil {
		t.Fatal(err)
	}
	if !w.IdentityKey().IsEqual(key.PubKey()) || w.Signer().IdentityHex() != hex.EncodeToString(key.PubKey().Compressed()) {
		t.Fatal("the wallet's identity is not the key")
	}
	if w.Pool != primary.Pool || w.Dir() != "" {
		t.Fatal("the wallet must share the pool and have no home of its own")
	}
	after, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatal("FromKey wrote to the home")
	}
	a, _ := primary.FundScript()
	b, err := w.FundScript()
	if err != nil || a.Equals(b) {
		t.Fatalf("fund script: %v", err)
	}
	if _, err := FromKey(nil, primary.Pool, testProfile); err == nil {
		t.Fatal("a nil key was taken")
	}
	if _, err := FromKey(key, primary.Pool, Profile{}); err == nil {
		t.Fatal("an empty profile was taken")
	}
}
