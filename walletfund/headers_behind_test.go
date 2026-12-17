package walletfund

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/testchain"
)

// lagHeaders is the chain's native header service held below the chain: it
// reports tip and holds no header above it (a 404), until it has answered
// its tip misses times; after that it is the chain's own. With wrong set it
// is at the chain's tip and answers another root for every height: a
// source on another chain, which is not behind.
type lagHeaders struct {
	chain       *testchain.Chain
	tip         uint32
	misses      atomic.Int32 // low tip answers left; negative never catches up
	wrong       bool
	roots, tips atomic.Int32
}

func (l *lagHeaders) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	lagging := l.misses.Load() != 0
	switch {
	case r.URL.Path == "/v1/tip":
		l.tips.Add(1)
		if lagging && !l.wrong {
			// The source catches up after a tip answer, so a root it
			// does not hold and the tip that explains it agree.
			if l.misses.Load() > 0 {
				l.misses.Add(-1)
			}
			_, _ = fmt.Fprintf(w, `{"height":%d}`, l.tip)
			return
		}
	case strings.HasPrefix(r.URL.Path, "/v1/root/"):
		l.roots.Add(1)
		h, _ := strconv.ParseUint(strings.TrimPrefix(r.URL.Path, "/v1/root/"), 10, 32)
		if l.wrong {
			_, _ = fmt.Fprintf(w, `{"height":%d,"merkleRoot":%q}`, h, strings.Repeat("ab", 32))
			return
		}
		if lagging && uint32(h) > l.tip {
			w.WriteHeader(http.StatusNotFound)
			return
		}
	}
	l.chain.ServeHTTP(w, r)
}

// settled waits as producer.Payer.Await does: it has the block mined, then
// polls the caller's checked proof sources (nodeapi.WaitSettledOn) until
// the proof is there or its own time is up.
type settled struct {
	chain *testchain.Chain
	src   *nodeapi.Sources
	mined bool
	calls int
}

func (s *settled) Await(ctx context.Context, what string, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
	s.calls++
	if !s.mined {
		s.chain.Mine()
		s.mined = true
	}
	wctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	mp, h, err := nodeapi.WaitSettledOn(wctx, s.src, s.src, tx, 5*time.Millisecond)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: waiting for a proof: %w", what, err)
	}
	return mp, h, nil
}

// behindRig is a payment from the wallet's own unmined change, read through
// the real path: a headers.Client on a header service that lags, the
// sources ParseChain builds over it (every proof Checked), and a wait on
// those sources.
func behindRig(t *testing.T, misses int32, wrong bool) (*lagHeaders, *settled, func(Awaiter, Options) (*Payment, error)) {
	t.Helper()
	r := newRig(t)
	w := &standIn{t: t, r: r, e: r.home(t, true), chained: true}
	app := r.home(t, false)
	fund, _ := app.Signer().FundScript()
	p, err := Pay(context.Background(), w, "test", fund, 7_000, "Fund the pool")
	if err != nil {
		t.Fatal(err)
	}
	lag := &lagHeaders{chain: r.chain, tip: r.chain.Height(), wrong: wrong}
	lag.misses.Store(misses)
	srv := httptest.NewServer(lag)
	t.Cleanup(srv.Close)
	hc := headers.New(srv.URL)
	src, err := nodeapi.ParseChain("asset:"+r.asset.Base, nodeapi.ChainOptions{Headers: hc})
	if err != nil {
		t.Fatal(err)
	}
	wait := &settled{chain: r.chain, src: src}
	return lag, wait, func(a Awaiter, o Options) (*Payment, error) {
		im, err := ImportWith(context.Background(), p, fund, hc, a, src, o)
		if err == nil && (im.Sats != 7_000 || im.Txid != p.Txid) {
			t.Fatalf("imported %+v", im)
		}
		return p, err
	}
}

// The payment is mined and the headers are below its block: the wait's
// checked source refuses the proof. That refusal is asked again, and the
// payment is taken once the headers have the block.
func TestTheWaitAsksHeadersThatAreBehindAgain(t *testing.T) {
	_, wait, imp := behindRig(t, 2, false)
	var told []error
	if _, err := imp(wait, Options{Settle: 5 * time.Second, Step: time.Millisecond, Notify: func(_ time.Duration, err error) { told = append(told, err) }}); err != nil {
		t.Fatal(err)
	}
	if len(told) != 2 || wait.calls != 3 {
		t.Fatalf("told %d times, waited %d times; want 2 and 3", len(told), wait.calls)
	}
	for _, e := range told {
		if !errors.Is(e, headers.ErrNotReached) || !errors.Is(e, nodeapi.ErrProofRefused) || !Behind(e) {
			t.Fatalf("told of %v", e)
		}
	}
}

// The same on the read by txid, after a wait that does not ask the headers.
func TestTheImportAsksHeadersThatAreBehindAgain(t *testing.T) {
	_, wait, imp := behindRig(t, 2, false)
	told := 0
	if _, err := imp(miner{c: wait.chain}, Options{Settle: 5 * time.Second, Step: time.Millisecond, Notify: func(_ time.Duration, err error) {
		if !errors.Is(err, headers.ErrNotReached) {
			t.Errorf("told of %v", err)
		}
		told++
	}}); err != nil {
		t.Fatal(err)
	}
	if told != 2 {
		t.Fatalf("told %d times, want 2", told)
	}
}

// Headers that stay behind end both askings inside the one settle window,
// as a pending payment that names its txid.
func TestHeadersThatStayBehindEndAsPending(t *testing.T) {
	for _, path := range []string{"wait", "import"} {
		_, wait, imp := behindRig(t, -1, false)
		var a Awaiter = wait
		if path == "import" {
			a = miner{c: wait.chain}
		}
		start := time.Now()
		p, err := imp(a, Options{Settle: 60 * time.Millisecond, Step: 5 * time.Millisecond})
		var pe *PendingError
		if !errors.As(err, &pe) || pe.Txid != p.Txid || !errors.Is(err, headers.ErrNotReached) {
			t.Fatalf("%s: headers still behind: %v", path, err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("%s: took %s", path, d)
		}
		// Asking once (Settle below zero) does not wait.
		_, wait, imp = behindRig(t, -1, false)
		a = wait
		if path == "import" {
			a = miner{c: wait.chain}
		}
		notified := false
		if _, err := imp(a, Options{Settle: -1, Notify: func(time.Duration, error) { notified = true }}); !errors.As(err, &pe) || notified {
			t.Fatalf("%s: asked once: %v, notified %v", path, err, notified)
		}
	}
}

// Headers at the block's height that hold another root are not behind: the
// refusal stands and nothing is asked again.
func TestARefusalFromHeadersThatAreNotBehindStands(t *testing.T) {
	for _, path := range []string{"wait", "import"} {
		_, wait, imp := behindRig(t, -1, true)
		var a Awaiter = wait
		if path == "import" {
			a = miner{c: wait.chain}
		}
		notified := false
		p, err := imp(a, Options{Settle: 5 * time.Second, Step: time.Millisecond, Notify: func(time.Duration, error) { notified = true }})
		var pe *PendingError
		if !errors.As(err, &pe) || pe.Txid != p.Txid || !errors.Is(err, nodeapi.ErrProofRefused) || errors.Is(err, headers.ErrNotReached) || notified {
			t.Fatalf("%s: another chain's headers: %v, notified %v", path, err, notified)
		}
		if path == "wait" && wait.calls != 1 {
			t.Fatalf("waited %d times, want 1", wait.calls)
		}
	}
}
