package sigbackend

import (
	"crypto/sha256"
	"slices"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
)

func TestParse(t *testing.T) {
	for s, want := range map[string]Backend{
		"go": Go, "default": Go, "native": Native, "bdk": Native,
	} {
		if b, err := Parse(s); err != nil || b != want {
			t.Fatalf("Parse(%q) = %q, %v", s, b, err)
		}
	}
	for _, s := range []string{"", "Go", "BDK", "decred"} {
		if _, err := Parse(s); err == nil {
			t.Fatalf("Parse(%q) accepted", s)
		}
	}
}

// TestBackends signs under each backend compiled in and verifies every
// signature under every backend: all are low-S and cross-verify.
func TestBackends(t *testing.T) {
	defer func() { _ = Install(Go) }()
	priv, _ := ec.PrivateKeyFromBytes([]byte("bcommon sigbackend test key 0001"))
	digest := sha256.Sum256([]byte("bcommon"))
	wrong := sha256.Sum256([]byte("other"))
	backends := Available()
	if NativeAvailable() != slices.Contains(backends, Native) {
		t.Fatalf("Available() = %v with native %v", backends, NativeAvailable())
	}
	if !NativeAvailable() {
		if err := Install(Native); err == nil {
			t.Fatal("Native installed in a binary without it")
		}
		if Name() != Go {
			t.Fatalf("a refused install left %q", Name())
		}
	}
	t.Logf("backends compiled in: %v", backends)
	var sigs []*ec.Signature
	for _, b := range backends {
		if err := Install(b); err != nil {
			t.Fatal(err)
		}
		if Name() != b {
			t.Fatalf("Name() = %q after installing %q", Name(), b)
		}
		sig, err := priv.Sign(digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, sig)
	}
	for _, b := range backends {
		if err := Install(b); err != nil {
			t.Fatal(err)
		}
		for i, sig := range sigs {
			if !sig.Verify(digest[:], priv.PubKey()) {
				t.Fatalf("%s did not verify the signature made under %s", b, backends[i])
			}
			if sig.Verify(wrong[:], priv.PubKey()) {
				t.Fatalf("%s verified a wrong digest", b)
			}
		}
	}
	if got := InstallDefault(); NativeAvailable() != (got == Native) || Name() != got {
		t.Fatalf("InstallDefault chose %q, installed %q", got, Name())
	}
	if err := Install("x"); err == nil {
		t.Fatal("unknown backend installed")
	}
}

// TestRegister: a verifier registered under a name is parsed, listed and
// installed in both of go-sdk's hooks, and Go takes it out again. Taken
// names, a second registration and a nil verifier are refused.
func TestRegister(t *testing.T) {
	defer func() { _ = Install(Go) }()
	priv, _ := ec.PrivateKeyFromBytes([]byte("bcommon sigbackend test key 0003"))
	d := sha256.Sum256([]byte("hooks"))
	sig, err := priv.Sign(d[:])
	if err != nil {
		t.Fatal(err)
	}
	called := false
	refuse := func(_, _, _ []byte) bool { called = true; return false }
	for _, name := range []Backend{"", Go, Native, "default", "bdk"} {
		if err := Register(name, refuse); err == nil {
			t.Fatalf("the name %q was registered", name)
		}
	}
	if err := Register("refuser", nil); err == nil {
		t.Fatal("a nil verifier was registered")
	}
	if err := Register("refuser", refuse); err != nil {
		t.Fatal(err)
	}
	if err := Register("refuser", refuse); err == nil {
		t.Fatal("a name was registered twice")
	}
	if b, err := Parse("refuser"); err != nil || b != "refuser" || !slices.Contains(Available(), b) {
		t.Fatalf("Parse and Available after Register: %q %v %v", b, err, Available())
	}
	if err := Install("refuser"); err != nil || Name() != "refuser" {
		t.Fatal(err)
	}
	if sig.Verify(d[:], priv.PubKey()) || !called {
		t.Fatalf("the registered verifier is not consulted (called %v)", called)
	}
	called = false
	if err := interpreterSpend(priv); err == nil || !called {
		t.Fatalf("the interpreter does not consult it (called %v, %v)", called, err)
	}
	if err := Install(Go); err != nil {
		t.Fatal(err)
	}
	called = false
	if !sig.Verify(d[:], priv.PubKey()) || called {
		t.Fatalf("Install(Go) left a hook in place (called %v)", called)
	}
	if err := interpreterSpend(priv); err != nil || called {
		t.Fatalf("Install(Go) left the interpreter's hook in place (called %v, %v)", called, err)
	}
}

// interpreterSpend runs a P2PKH spend by priv through the script
// interpreter: its OP_CHECKSIG goes through the interpreter's hook.
func interpreterSpend(priv *ec.PrivateKey) error {
	addr, err := script.NewAddressFromPublicKey(priv.PubKey(), true)
	if err != nil {
		return err
	}
	lock, err := p2pkh.Lock(addr)
	if err != nil {
		return err
	}
	src := transaction.NewTransaction()
	src.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: lock})
	unlock, err := p2pkh.Unlock(priv, nil)
	if err != nil {
		return err
	}
	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{
		SourceTXID: src.TxID(), SourceTransaction: src, SequenceNumber: 0xffffffff, UnlockingScriptTemplate: unlock,
	})
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 900, LockingScript: lock})
	if err := tx.Sign(); err != nil {
		return err
	}
	return interpreter.NewEngine().Execute(
		interpreter.WithTx(tx, 0, src.Outputs[0]), interpreter.WithForkID(), interpreter.WithAfterGenesis())
}
