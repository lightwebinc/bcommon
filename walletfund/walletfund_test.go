package walletfund

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/testchain"
)

var testProfile = bwallet.Profile{
	FundProtocol:   wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: "vector sample"},
	FundKeyID:      "coin",
	FundBasket:     "vector sample coin",
	Version:        "vector-sample-1",
	LegacyPoolFile: "coins.json",
}

type rig struct {
	chain *testchain.Chain
	asset *nodeapi.Asset
	rpc   *nodeapi.RPC
}

func newRig(t *testing.T) *rig {
	t.Helper()
	c := testchain.New(700)
	c.SetHold(true)
	s := httptest.NewServer(c)
	t.Cleanup(s.Close)
	return &rig{chain: c, asset: &nodeapi.Asset{Base: s.URL}, rpc: &nodeapi.RPC{URL: s.URL + "/rpc", ID: "t"}}
}

func (r *rig) home(t *testing.T, funded bool) *bwallet.Embedded {
	t.Helper()
	e, err := bwallet.Create(t.TempDir(), testProfile)
	if err != nil {
		t.Fatal(err)
	}
	if funded {
		r.chain.SetHold(false)
		if _, _, err := bwallet.FundFromCoinbase(context.Background(), e.Signer(), e.Pool, r.rpc, r.asset, 110, 0); err != nil {
			t.Fatal(err)
		}
		r.chain.SetHold(true)
	}
	return e
}

// standIn is a BRC-100 wallet over a funded home: createAction pays from
// its pool and broadcasts (the chain holds it unmined); with chained set it
// pays from change of its own not yet mined.
type standIn struct {
	wallet.Interface
	t       *testing.T
	r       *rig
	e       *bwallet.Embedded
	chained bool
	taken   []wallet.InternalizeActionArgs
}

func (s *standIn) pay(ctx context.Context, from mint.Input, lock *script.Script, sats uint64) *transaction.Transaction {
	s.t.Helper()
	change, _ := s.e.Signer().FundScript()
	tx, err := mint.Payment(ctx, lock, sats, from, change, mint.NetworkFees)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := s.r.chain.Send(tx); err != nil {
		s.t.Fatal(err)
	}
	return tx
}

func (s *standIn) CreateAction(ctx context.Context, args wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	p := &producer.Payer{Pool: s.e.Pool, Tip: s.r.chain.Height(), Keys: map[string]*bwallet.Signer{s.e.Signer().IdentityHex(): s.e.Signer()}, Asset: s.r.asset}
	from, err := p.TakeAtLeast(ctx, 50_000)
	if err != nil {
		return nil, err
	}
	o := args.Outputs[0]
	lock := script.Script(o.LockingScript)
	if s.chained {
		// First to itself, then the payment from that unmined change.
		self, _ := s.e.Signer().FundScript()
		first := s.pay(ctx, from, self, 20_000)
		from = mint.Input{Tx: first, Vout: 1, Unlocker: from.Unlocker}
	}
	tx := s.pay(ctx, from, &lock, o.Satoshis)
	beef, err := funding.BEEF(tx)
	if err != nil {
		return nil, err
	}
	return &wallet.CreateActionResult{Txid: *tx.TxID(), Tx: beef}, nil
}

func (s *standIn) GetPublicKey(context.Context, wallet.GetPublicKeyArgs, string) (*wallet.GetPublicKeyResult, error) {
	return &wallet.GetPublicKeyResult{PublicKey: s.e.Signer().IdentityKey()}, nil
}

func (s *standIn) InternalizeAction(_ context.Context, args wallet.InternalizeActionArgs, _ string) (*wallet.InternalizeActionResult, error) {
	s.taken = append(s.taken, args)
	return &wallet.InternalizeActionResult{Accepted: true}, nil
}

// miner is an Awaiter that mines what the chain holds, or fails.
type miner struct {
	c    *testchain.Chain
	fail bool
}

func (m miner) Await(_ context.Context, _ string, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
	if m.fail {
		return nil, 0, errors.New("no block in time")
	}
	m.c.Mine()
	mp, h, ok := m.c.Proof(tx.TxID().String())
	if !ok {
		return nil, 0, errors.New("not mined")
	}
	return mp, h, nil
}

func TestPayAndImport(t *testing.T) {
	for _, chained := range []bool{false, true} {
		r := newRig(t)
		ctx := context.Background()
		w := &standIn{t: t, r: r, e: r.home(t, true), chained: chained}
		app := r.home(t, false)
		fund, _ := app.Signer().FundScript()
		p, err := Pay(ctx, w, "test", fund, 7_000, "Fund the pool")
		if err != nil {
			t.Fatal(err)
		}
		im, err := Import(ctx, p, fund, r.chain, miner{c: r.chain}, r.asset)
		if err != nil {
			t.Fatalf("chained %v: %v", chained, err)
		}
		if !im.Mined || im.Sats != 7_000 || im.Txid != p.Txid || len(im.Outputs) != 1 || im.Outputs[0].Unproven {
			t.Fatalf("chained %v: %+v", chained, im)
		}
		// The chained case needs a chain view to read it by txid.
		if chained {
			p2, _ := Pay(ctx, w, "test", fund, 7_000, "Fund the pool")
			var pe *PendingError
			if _, err := Import(ctx, p2, fund, r.chain, miner{c: r.chain}, nil); !errors.As(err, &pe) || pe.Txid != p2.Txid {
				t.Fatalf("no chain view: %v", err)
			}
		}
	}
}

func TestImportRefusals(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	w := &standIn{t: t, r: r, e: r.home(t, true)}
	app := r.home(t, false)
	fund, _ := app.Signer().FundScript()
	other, _ := r.home(t, false).Signer().FundScript()
	p, err := Pay(ctx, w, "test", other, 7_000, "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Import(ctx, p, fund, r.chain, miner{c: r.chain}, r.asset); !errors.Is(err, bwallet.ErrPaysNothing) {
		t.Fatalf("pays another script: %v", err)
	}
	p, _ = Pay(ctx, w, "test", fund, 7_000, "x")
	var pe *PendingError
	if _, err := Import(ctx, p, fund, r.chain, miner{fail: true}, r.asset); !errors.As(err, &pe) || pe.Txid != p.Txid {
		t.Fatalf("not mined in time: %v", err)
	}
	if _, err := Import(ctx, &Payment{Txid: "ab"}, fund, r.chain, miner{c: r.chain}, r.asset); !errors.As(err, &pe) {
		t.Fatalf("no transaction: %v", err)
	}
	if _, err := Pay(ctx, w, "test", fund, 0, "x"); err == nil {
		t.Fatal("a payment of nothing")
	}
	// A payment that pays another script names its txid.
	if p, err = Pay(ctx, w, "test", other, 7_000, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := Import(ctx, p, fund, r.chain, miner{c: r.chain}, r.asset); !errors.Is(err, bwallet.ErrPaysNothing) || !strings.Contains(err.Error(), p.Txid) {
		t.Fatalf("pays nothing, no txid: %v", err)
	}
	// One imported, spent since, and handed over again is refused.
	p, _ = Pay(ctx, w, "test", fund, 7_000, "x")
	im, err := Import(ctx, p, fund, r.chain, miner{c: r.chain}, r.asset)
	if err != nil {
		t.Fatal(err)
	}
	r.chain.SpendElsewhere(im.Txid, im.Outputs[0].Vout, strings.Repeat("ee", 32))
	if _, err := Import(ctx, p, fund, r.chain, miner{c: r.chain}, r.asset); !errors.Is(err, bwallet.ErrSpent) {
		t.Fatalf("a spent payment again: %v", err)
	}
}

// failing is a wallet whose createAction fails after it made the payment,
// naming it, as a wallet whose broadcast failed does.
type failing struct {
	wallet.Interface
	why string
}

func (f failing) CreateAction(context.Context, wallet.CreateActionArgs, string) (*wallet.CreateActionResult, error) {
	return nil, errors.New(f.why)
}

func TestPayFailureNamesTheTxid(t *testing.T) {
	ctx := context.Background()
	lock := script.Script([]byte{0x51})
	id := strings.Repeat("Ab", 32)
	var pe *PendingError
	if _, err := Pay(ctx, failing{why: "WERR_REVIEW_ACTIONS: action " + id + " was not sent: 503"}, "t", &lock, 5, "x"); !errors.As(err, &pe) || pe.Txid != strings.ToLower(id) {
		t.Fatalf("a review error naming the payment: %v", err)
	}
	// Any other error naming a txid names an input, not the payment.
	if _, err := Pay(ctx, failing{why: "insufficient funds: input " + id + ".0 is spent"}, "t", &lock, 5, "x"); err == nil || errors.As(err, &pe) || !strings.Contains(err.Error(), "import it by its txid") {
		t.Fatalf("an error naming an input: %v", err)
	}
	if _, err := Pay(ctx, failing{why: "the user refused"}, "t", &lock, 5, "x"); err == nil || errors.As(err, &pe) {
		t.Fatalf("a refusal is no pending payment: %v", err)
	}
}

func TestRemit(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	w := &standIn{t: t, r: r, e: r.home(t, true)}
	app := r.home(t, true)
	key, err := Identity(ctx, w, "test")
	if err != nil || key != w.e.Signer().IdentityHex() {
		t.Fatalf("identity %q: %v", key, err)
	}
	prefix, suffix := base64.StdEncoding.EncodeToString([]byte("prefix-1")), base64.StdEncoding.EncodeToString([]byte("suffix-1"))
	dest, err := app.Signer().PaymentDestination(ctx, key, prefix, suffix)
	if err != nil {
		t.Fatal(err)
	}
	p := &producer.Payer{Pool: app.Pool, Tip: r.chain.Height(), Keys: map[string]*bwallet.Signer{app.Signer().IdentityHex(): app.Signer()}, Asset: r.asset}
	from, err := p.TakeAtLeast(ctx, 10_000)
	if err != nil {
		t.Fatal(err)
	}
	change, _ := app.Signer().FundScript()
	tx, err := mint.Payment(ctx, dest, 3_000, from, change, mint.NetworkFees)
	if err != nil {
		t.Fatal(err)
	}
	beef, _ := funding.BEEF(tx)
	if err := Remit(ctx, w, "test", beef, 0, prefix, suffix, app.Signer().IdentityHex(), "Payment back"); err != nil {
		t.Fatal(err)
	}
	got := w.taken[0].Outputs[0].PaymentRemittance
	// On the JSON wire the derivation is the base64 strings the key was
	// derived under, which a TypeScript wallet uses as they are.
	b, _ := json.Marshal(got)
	var sent struct{ DerivationPrefix, DerivationSuffix string }
	if err := json.Unmarshal(b, &sent); err != nil || sent.DerivationPrefix != prefix || sent.DerivationSuffix != suffix {
		t.Fatalf("on the wire %s", b)
	}
	// The wallet's key re-derives the payment's lock from what it was sent.
	d := &bwallet.Derivation{SecurityLevel: int(bwallet.PaymentProtocol.SecurityLevel), Protocol: bwallet.PaymentProtocol.Protocol,
		KeyID:           bwallet.PaymentKeyID(base64.StdEncoding.EncodeToString(got.DerivationPrefix), base64.StdEncoding.EncodeToString(got.DerivationSuffix)),
		CounterpartyHex: hex.EncodeToString(got.SenderIdentityKey.Compressed()), OwnerHex: key}
	want, err := w.e.Signer().DerivedScript(ctx, d)
	if err != nil || !want.Equals(tx.Outputs[0].LockingScript) {
		t.Fatalf("the wallet's key does not re-derive the payment's lock: %v", err)
	}
	if err := Remit(ctx, w, "test", beef, 0, "not base64!", suffix, app.Signer().IdentityHex(), "x"); err == nil {
		t.Fatal("a bad prefix was sent")
	}
}
