package devchain

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/bcommon/wirewallet"
)

// payee is a wallet that takes a BRC-29 payment as a wallet must: the
// Atomic BEEF's transaction is proven against the chain, and the output
// pays the key it derives for itself from the remittance.
type payee struct {
	wallet.Interface
	key   *ec.PrivateKey
	chain *testchain.Chain

	mu  sync.Mutex
	got []uint64
}

func (p *payee) GetPublicKey(_ context.Context, args wallet.GetPublicKeyArgs, _ string) (*wallet.GetPublicKeyResult, error) {
	if !args.IdentityKey {
		return nil, errors.New("only the identity key")
	}
	return &wallet.GetPublicKeyResult{PublicKey: p.key.PubKey()}, nil
}

func (p *payee) InternalizeAction(ctx context.Context, args wallet.InternalizeActionArgs, _ string) (*wallet.InternalizeActionResult, error) {
	tx, err := transaction.NewTransactionFromBEEF(args.Tx)
	if err != nil {
		return nil, err
	}
	if tx.MerklePath == nil {
		return nil, errors.New("not proven")
	}
	root, err := tx.MerklePath.ComputeRoot(tx.TxID())
	if err != nil {
		return nil, err
	}
	if ok, _ := p.chain.IsValidRootForHeight(ctx, root, tx.MerklePath.BlockHeight); !ok {
		return nil, errors.New("the proof is not the chain's")
	}
	if len(args.Outputs) != 1 || args.Outputs[0].Protocol != wallet.InternalizeProtocolWalletPayment {
		return nil, errors.New("one wallet payment")
	}
	o := args.Outputs[0]
	r := o.PaymentRemittance
	keyID := bwallet.PaymentKeyID(base64.StdEncoding.EncodeToString(r.DerivationPrefix), base64.StdEncoding.EncodeToString(r.DerivationSuffix))
	pub, err := wallet.NewKeyDeriver(p.key).DerivePublicKey(bwallet.PaymentProtocol, keyID,
		wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: r.SenderIdentityKey}, true)
	if err != nil {
		return nil, err
	}
	addr, err := script.NewAddressFromPublicKey(pub, false)
	if err != nil {
		return nil, err
	}
	lock, err := p2pkh.Lock(addr)
	if err != nil {
		return nil, err
	}
	out := tx.Outputs[o.OutputIndex]
	if !bytes.Equal(*out.LockingScript, *lock) {
		return nil, errors.New("the output does not pay my derived key")
	}
	p.mu.Lock()
	p.got = append(p.got, out.Satoshis)
	p.mu.Unlock()
	return &wallet.InternalizeActionResult{Accepted: true}, nil
}

func TestFundPaysTheWalletMinedCoin(t *testing.T) {
	key, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "journal")
	chain := testchain.New(700)
	h, err := Journaled(chain, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	p := &payee{key: key, chain: chain}
	ws := httptest.NewServer(wirewallet.Serve(p))
	defer ws.Close()

	var out, errOut bytes.Buffer
	if code := Main(Options{App: "app"}, []string{"fund", "-chain", srv.URL, "-wallet", ws.URL, "-sats", "12345"}, &out, &errOut); code != 0 {
		t.Fatalf("fund: %d: %s", code, errOut.String())
	}
	if len(p.got) != 1 || p.got[0] != 12345 {
		t.Fatalf("the wallet took %v", p.got)
	}
	txid := strings.TrimSuffix(strings.Fields(out.String())[9], ",")
	if !chain.Mined(txid) || !strings.Contains(out.String(), "the wallet took it") {
		t.Fatalf("%q is not mined: %s", txid, out.String())
	}

	// The fund went through the RPC, so the journal replays it.
	again := testchain.New(700)
	if _, err := Journaled(again, path, nil); err != nil {
		t.Fatal(err)
	}
	if !again.Mined(txid) || again.Height() != chain.Height() {
		t.Fatalf("replayed: mined %v, tip %d, want %d", again.Mined(txid), again.Height(), chain.Height())
	}
}

func TestFundRefusesUsage(t *testing.T) {
	for _, args := range [][]string{
		{"fund"},
		{"fund", "-wallet", "http://127.0.0.1:1", "extra"},
		{"fund", "-wallet", "http://192.0.2.1:3301"},
	} {
		var out, errOut bytes.Buffer
		if code := Main(Options{App: "app"}, args, &out, &errOut); code != 2 {
			t.Fatalf("%v: %d, want 2", args, code)
		}
	}
	var out, errOut bytes.Buffer
	if code := Main(Options{App: "app"}, []string{"fund", "-wallet", "http://127.0.0.1:1", "-sats", "0"}, &out, &errOut); code != 1 {
		t.Fatalf("-sats 0: %d, want 1", code)
	}
}
