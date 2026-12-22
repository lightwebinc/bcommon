package carrier_test

import (
	"errors"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/mint"
)

func TestReclaim(t *testing.T) {
	f := newFixture(t)
	to, _ := script.NewFromHex("76a914" + "00000000000000000000000000000000000000ff" + "88ac")
	stamps := []carrier.Stamp{{Tree: f.funding, Vout: 0}, {Tree: f.funding, Vout: 2}}
	tx, back, err := carrier.Reclaim(f.ctx, f.w, originator, params(), stamps, to, mint.DefaultFees)
	if err != nil {
		t.Fatal(err)
	}
	fee := 6000 - back
	need, _ := mint.DefaultFees.For(tx.Size())
	if len(tx.Inputs) != 2 || len(tx.Outputs) != 1 || tx.Outputs[0].Satoshis != back || !tx.Outputs[0].LockingScript.Equals(to) || fee < need || fee > need+mint.DefaultFees.Floor {
		t.Fatalf("back %d, fee %d for %d bytes", back, fee, tx.Size())
	}
	if !f.spv(tx) {
		t.Fatal("the reclaim does not verify")
	}
	if _, _, err := carrier.Reclaim(f.ctx, f.w, originator, params(), stamps[:0], to, mint.DefaultFees); err == nil {
		t.Fatal("no stamps taken")
	}
	one := []carrier.Stamp{{Tree: f.funding, Vout: 1}}
	if _, _, err := carrier.Reclaim(f.ctx, f.w, originator, params(), one, to, mint.DefaultFees); !errors.Is(err, carrier.ErrTooLittle) {
		t.Fatalf("1 sat: %v", err)
	}
	// Not the wallet's funding key: refused before signing.
	stranger := f.funding.ShallowClone()
	out := *stranger.Outputs[0]
	out.LockingScript = to
	stranger.Outputs[0] = &out
	if _, _, err := carrier.Reclaim(f.ctx, f.w, originator, params(), []carrier.Stamp{{Tree: stranger, Vout: 0}}, to, mint.DefaultFees); !errors.Is(err, carrier.ErrFundingKey) {
		t.Fatalf("a foreign lock: %v", err)
	}
}
