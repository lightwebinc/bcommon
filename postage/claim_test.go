package postage_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/verify"
)

// noHeaders is a header source that must not be asked.
type noHeaders struct{ t *testing.T }

func (n noHeaders) IsValidRootForHeight(context.Context, *chainhash.Hash, uint32) (bool, error) {
	n.t.Error("a claim check asked the header source for a root")
	return false, errors.New("asked")
}

func (n noHeaders) CurrentHeight(context.Context) (uint32, error) {
	n.t.Error("a claim check asked the header source for its tip")
	return 0, errors.New("asked")
}

// TestClaimVectors: every claim case, raw and as an object that names its
// sheet by txid, with nothing asked and nothing recorded.
func TestClaimVectors(t *testing.T) {
	v := readPostageVector(t)
	ctx := context.Background()
	if len(v.Claims) < 20 {
		t.Fatalf("the vector holds %d claim cases", len(v.Claims))
	}
	for _, c := range v.Claims {
		t.Run(c.Name, func(t *testing.T) {
			raw := goldentest.Hex(t, c.CarrierHex)
			p := profileOf(t, v, c.Profile, false)
			seen := &memSeen{m: map[postage.Outpoint][32]byte{}}
			ver := &postage.Verifier{Headers: noHeaders{t}, Policy: postage.Policy{MinValue: 1 << 40, MaxAge: 1, MinConf: 9, Seen: seen}}
			got, code, why := ver.CheckClaim(ctx, raw, p)
			check := func(got *postage.Claim, code verify.Code, why string) {
				t.Helper()
				if string(code) != c.Code {
					t.Fatalf("code %s (%s), want %s", code, why, c.Code)
				}
				if len(seen.m) != 0 {
					t.Fatal("a claim check recorded a stamp")
				}
				if c.Claim == nil {
					if got != nil {
						t.Fatal("a refused claim was returned")
					}
					return
				}
				w := c.Claim
				if hex.EncodeToString(got.Minter[:]) != w.MinterHex || got.Outpoint.Txid.String() != w.SheetTxid || got.Outpoint.Index != w.Vout ||
					got.Value != w.Value || hex.EncodeToString(got.Lock) != w.LockHex || hex.EncodeToString(got.Payload) != w.PayloadHex ||
					got.Carrier.String() != w.Carrier {
					t.Fatalf("claim %+v, want %+v", got, w)
				}
			}
			check(got, code, why)
			o, err := postage.ParseObject(txidOnly(t, raw), 0, p)
			if err != nil {
				if c.Code != "REFUSED-DECODE" {
					t.Fatal(err)
				}
				return
			}
			got, code, why = ver.CheckObjectClaim(ctx, o, p)
			check(got, code, why)
		})
	}
}

// txidOnly wraps a raw carrier as BEEF V2 naming its sheet by txid.
func txidOnly(t *testing.T, raw []byte) []byte {
	t.Helper()
	tx, err := transaction.NewTransactionFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	b := transaction.NewBeefV2()
	parent := *tx.Inputs[0].SourceTXID
	b.Transactions[parent] = &transaction.BeefTx{DataFormat: transaction.TxIDOnly, KnownTxID: &parent}
	id := tx.TxID()
	b.Transactions[*id] = &transaction.BeefTx{DataFormat: transaction.RawTx, Transaction: tx}
	b.NewestTxID = id
	out, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestClaimRefusesWhatItCannotRebuild: a stamp made out to a door, an
// incomplete profile and a check cut short are no verdict.
func TestClaimRefusesWhatItCannotRebuild(t *testing.T) {
	v := readPostageVector(t)
	door, _ := vectorDoor(t, v)
	raw := goldentest.Hex(t, v.Claims[0].CarrierHex)
	p := profileOf(t, v, "", false)
	ctx := context.Background()
	if _, code, _ := (&postage.Verifier{Policy: postage.Policy{To: postage.WalletBinder(door, v.Originator)}}).CheckClaim(ctx, raw, p); code != verify.Error {
		t.Fatalf("a door's own stamps: %s", code)
	}
	bad := p
	bad.IdentityOf = nil
	if _, code, _ := (&postage.Verifier{}).CheckClaim(ctx, raw, bad); code != verify.Error {
		t.Fatalf("an incomplete profile: %s", code)
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	if _, code, _ := (&postage.Verifier{}).CheckClaim(done, raw, p); code != verify.Error {
		t.Fatalf("a check cut short: %s", code)
	}
	if _, code, _ := (&postage.Verifier{MaxBytes: 10}).CheckClaim(ctx, raw, p); code != verify.RefusedDecode {
		t.Fatalf("over the bound: %s", code)
	}
	if _, code, _ := (&postage.Verifier{}).CheckObjectClaim(ctx, nil, p); code != verify.Error {
		t.Fatalf("no object: %s", code)
	}
}

// TestObject: a carrier that brings its sheet is parsed once, its claim and
// its stamp are checked from many goroutines at once, and what it may hold
// is bounded.
func TestObject(t *testing.T) {
	v := readPostageVector(t)
	_, tr := vectorDoor(t, v)
	ctx := context.Background()
	p := profileOf(t, v, "", false)
	proof := func(name string) []byte {
		for _, c := range v.Cases {
			if c.Name == name {
				return goldentest.Hex(t, c.ProofHex)
			}
		}
		t.Fatalf("no case %q", name)
		return nil
	}
	pass := proof("pass")
	o, err := postage.ParseObject(pass, 0, p)
	if err != nil {
		t.Fatal(err)
	}
	if !o.HasSheet() {
		t.Fatal("the object's sheet was not found")
	}
	sp, err := o.SheetProof()
	if err != nil {
		t.Fatal(err)
	}
	ver := &postage.Verifier{Headers: tr}
	s, code, why := ver.AddSheet(ctx, sp, p)
	if code != verify.Verified || s.ID() != o.Sheet {
		t.Fatalf("%s: %s", code, why)
	}
	if again, err := s.Proof(); err != nil || !bytes.Equal(again, sp) {
		t.Fatalf("the sheet's proof is not the one it was taken with: %v", err)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, code, why := ver.CheckObjectClaim(ctx, o, p)
			if code != verify.Verified {
				t.Errorf("claim: %s (%s)", code, why)
				return
			}
			if sats, lock, ok := s.Output(c.Outpoint.Index); !ok || sats != c.Value || !bytes.Equal(lock, c.Lock) {
				t.Error("the sheet's output is not the stamp the claim is over")
			}
			if st, code, why := ver.CheckObjectOn(ctx, s, o, p); code != verify.Verified || st.Carrier != o.Carrier {
				t.Errorf("on the sheet: %s (%s)", code, why)
			}
		}()
	}
	wg.Wait()
	if _, _, ok := s.Output(99); ok {
		t.Fatal("an output the sheet does not have")
	}

	if n, err := postage.ParseObject(txidOnly(t, goldentest.Hex(t, v.Claims[0].CarrierHex)), 0, p); err != nil || n.HasSheet() {
		t.Fatalf("a sheet named by txid: %v", err)
	} else if _, err := n.SheetProof(); err == nil {
		t.Fatal("a proof of a sheet that did not come")
	}
	for name, want := range map[string]error{
		"a third transaction":        postage.ErrObject,
		"truncated":                  postage.ErrObject,
		"carrier with a Merkle path": postage.ErrNotCarrier,
		"no record":                  postage.ErrNotCarrier,
	} {
		if _, err := postage.ParseObject(proof(name), 0, p); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}
	if _, err := postage.ParseObject(pass, len(pass)-1, p); !errors.Is(err, postage.ErrObject) {
		t.Errorf("over the bound: %v", err)
	}
	// A second transaction that is not the sheet.
	b := transaction.NewBeefV2()
	carrierTx, _ := transaction.NewTransactionFromBytes(goldentest.Hex(t, v.Claims[0].CarrierHex))
	other, _ := transaction.NewTransactionFromBytes(goldentest.Hex(t, v.Claims[1].CarrierHex))
	id, oid := carrierTx.TxID(), other.TxID()
	b.Transactions[*oid] = &transaction.BeefTx{DataFormat: transaction.TxIDOnly, KnownTxID: oid}
	b.Transactions[*id] = &transaction.BeefTx{DataFormat: transaction.RawTx, Transaction: carrierTx}
	b.NewestTxID = id
	raw, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := postage.ParseObject(raw, 0, p); !errors.Is(err, postage.ErrObject) {
		t.Errorf("a stranger beside the carrier: %v", err)
	}
}
