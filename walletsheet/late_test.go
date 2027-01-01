package walletsheet_test

import (
	"context"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/wallet"
)

// late is a wallet that finishes signing an earlier sheet, whose caller gave
// up, just after its next list of actions.
type late struct {
	*fake
	finish func()
}

func (l *late) ListActions(ctx context.Context, a wallet.ListActionsArgs, s string) (*wallet.ListActionsResult, error) {
	res, err := l.fake.ListActions(ctx, a, s)
	if f := l.finish; f != nil {
		l.finish = nil
		f()
	}
	return res, err
}

func TestNoChildOfLate(t *testing.T) {
	r := newRig(t)
	coin := r.fund(5000)
	l := &late{fake: r.f}
	r.m.Wallet = l
	tr := r.trees(chain{}) // nothing mines
	tr.Named = true
	l.finish = func() { r.hold(order(4, 100, coin)) }
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	_, _, _, err := tr.Fund(ctx, 4)
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	for _, a := range r.f.acts {
		for _, in := range a.tx.Inputs {
			for _, p := range r.f.acts {
				if p != a && len(p.tx.Outputs) >= 4 && *in.SourceTXID == *p.tx.TxID() {
					t.Errorf("sheet %s built on %s, unsent and on no record (Fund: %v)", a.tx.TxID(), p.tx.TxID(), err)
				}
			}
		}
	}
}
