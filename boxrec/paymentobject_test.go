package boxrec

import (
	"errors"
	"reflect"
	"testing"
)

// Object writes what ParsePlaintext reads back, and refuses what the
// recipient would refuse as payment-shape.
func TestPaymentObject(t *testing.T) {
	const tok = "AAAAAAAAAAAAAAAAAAAAAA=="
	p := &Payment{BEEF: []byte{1, 2, 3}, DerivationPrefix: tok,
		Outputs: []PaymentOutput{{OutputIndex: 1, DerivationSuffix: tok, Satoshis: 500}, {OutputIndex: 0, DerivationSuffix: tok, Satoshis: 1}}}
	m, err := p.Object()
	if err != nil {
		t.Fatal(err)
	}
	doc := &Object{}
	doc.Set(PlainBody, "paid")
	doc.Set(PlainPayment, m)
	plain, err := EncodePlaintext(doc)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePlaintext(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Payment, p) {
		t.Fatalf("round trip: got %+v, want %+v", got.Payment, p)
	}

	for name, bad := range map[string]*Payment{
		"nil":          nil,
		"no outputs":   {BEEF: []byte{1}, DerivationPrefix: tok},
		"no prefix":    {BEEF: []byte{1}, Outputs: p.Outputs},
		"no beef":      {DerivationPrefix: tok, Outputs: p.Outputs},
		"zero sats":    {BEEF: []byte{1}, DerivationPrefix: tok, Outputs: []PaymentOutput{{DerivationSuffix: tok}}},
		"twice":        {BEEF: []byte{1}, DerivationPrefix: tok, Outputs: []PaymentOutput{p.Outputs[0], p.Outputs[0]}},
		"bad suffix":   {BEEF: []byte{1}, DerivationPrefix: tok, Outputs: []PaymentOutput{{DerivationSuffix: "x", Satoshis: 1}}},
		"over maxsafe": {BEEF: []byte{1}, DerivationPrefix: tok, Outputs: []PaymentOutput{{DerivationSuffix: tok, Satoshis: MaxSafe + 1}}},
	} {
		if _, err := bad.Object(); !errors.Is(err, ErrPaymentShape) {
			t.Errorf("%s: got %v, want payment-shape", name, err)
		}
	}
}
