package walletfund

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/nodeapi"
)

// lagging is a chain view behind the block: its first answers say it does
// not know the transaction, then that it does not know the output, as an
// indexer does for a block it has not taken in yet; or it fails otherwise.
type lagging struct {
	Chain
	unknownTx, unknownOut int // answers left of each kind
	other                 error
	asked                 int
}

func (l *lagging) TxRaw(ctx context.Context, txid string) ([]byte, error) {
	l.asked++
	if l.other != nil {
		return nil, l.other
	}
	if l.unknownTx != 0 {
		l.unknownTx--
		return nil, fmt.Errorf("%w: %s", nodeapi.ErrTxNotFound, txid)
	}
	return l.Chain.TxRaw(ctx, txid)
}

func (l *lagging) Proof(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error) {
	return l.Chain.Proof(ctx, txid)
}

func (l *lagging) Spender(ctx context.Context, txid string, vout uint32) (string, error) {
	if l.unknownOut != 0 {
		l.unknownOut--
		return "", fmt.Errorf("%w: output %d of %s: the view does not know the output", nodeapi.ErrSpendUnknown, vout, txid)
	}
	return l.Chain.(nodeapi.SpendSource).Spender(ctx, txid, vout)
}

// chainedPayment is a payment from the wallet's own unmined change: the
// import that waits for its block and reads it by txid.
func chainedPayment(t *testing.T) (*rig, *Payment, func(Chain, Options) error) {
	t.Helper()
	r := newRig(t)
	w := &standIn{t: t, r: r, e: r.home(t, true), chained: true}
	app := r.home(t, false)
	fund, _ := app.Signer().FundScript()
	p, err := Pay(context.Background(), w, "test", fund, 7_000, "Fund the pool")
	if err != nil {
		t.Fatal(err)
	}
	return r, p, func(c Chain, o Options) error {
		im, err := ImportWith(context.Background(), p, fund, r.chain, miner{c: r.chain}, c, o)
		if err == nil && (im.Sats != 7_000 || im.Txid != p.Txid) {
			t.Fatalf("imported %+v", im)
		}
		return err
	}
}

func TestImportAsksAViewThatIsBehindAgain(t *testing.T) {
	r, _, imp := chainedPayment(t)
	view := &lagging{Chain: r.asset, unknownTx: 2, unknownOut: 1}
	var waits []time.Duration
	err := imp(view, Options{Settle: 5 * time.Second, Step: time.Millisecond, Notify: func(w time.Duration, err error) {
		if !Behind(err) {
			t.Errorf("told of %v", err)
		}
		waits = append(waits, w)
	}})
	if err != nil {
		t.Fatal(err)
	}
	// Two unknown transactions, one unknown output: three waits, each twice the last.
	if len(waits) != 3 || waits[0] != time.Millisecond || waits[1] != 2*time.Millisecond || waits[2] != 4*time.Millisecond {
		t.Fatalf("waits %v", waits)
	}
}

func TestImportGivesUpOnAViewThatStaysBehind(t *testing.T) {
	r, p, imp := chainedPayment(t)
	view := &lagging{Chain: r.asset, unknownTx: -1}
	start := time.Now()
	err := imp(view, Options{Settle: 40 * time.Millisecond, Step: 5 * time.Millisecond})
	var pe *PendingError
	if !errors.As(err, &pe) || pe.Txid != p.Txid || !errors.Is(err, nodeapi.ErrTxNotFound) {
		t.Fatalf("still behind: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second || view.asked < 3 {
		t.Fatalf("took %s, asked %d", d, view.asked)
	}
	// Asking once (Settle below zero) does not wait.
	view = &lagging{Chain: r.asset, unknownTx: -1}
	if err := imp(view, Options{Settle: -1}); !errors.As(err, &pe) || view.asked != 1 {
		t.Fatalf("asked once: %v, asked %d", err, view.asked)
	}
}

func TestImportDoesNotAskAgainAfterAnotherError(t *testing.T) {
	r, p, imp := chainedPayment(t)
	view := &lagging{Chain: r.asset, other: errors.New("the view is broken")}
	notified := false
	err := imp(view, Options{Step: time.Millisecond, Notify: func(time.Duration, error) { notified = true }})
	var pe *PendingError
	if !errors.As(err, &pe) || pe.Txid != p.Txid || view.asked != 1 || notified || Behind(err) {
		t.Fatalf("another error: %v, asked %d, notified %v", err, view.asked, notified)
	}
}

func TestImportStopsAskingWhenItsContextEnds(t *testing.T) {
	r := newRig(t)
	w := &standIn{t: t, r: r, e: r.home(t, true), chained: true}
	app := r.home(t, false)
	fund, _ := app.Signer().FundScript()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := Pay(ctx, w, "test", fund, 7_000, "Fund the pool")
	if err != nil {
		t.Fatal(err)
	}
	view := &lagging{Chain: r.asset, unknownTx: -1}
	_, err = ImportWith(ctx, p, fund, r.chain, miner{c: r.chain}, view, Options{Step: time.Hour, Notify: func(time.Duration, error) { cancel() }})
	var pe *PendingError
	if !errors.As(err, &pe) || pe.Txid != p.Txid || !errors.Is(err, context.Canceled) {
		t.Fatalf("context ended: %v", err)
	}
}
