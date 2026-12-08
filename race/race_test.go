package race

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/spv"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/mint"
)

// The payout rule, value for value as it has paid: these rows were computed
// by the rule where it first lived, before it moved here.
func TestPayoutsGolden(t *testing.T) {
	for _, c := range []struct {
		r    uint64
		k    int
		want []uint64
	}{
		{0, 1, []uint64{0x0}},
		{0, 2, []uint64{0x0, 0x0}},
		{0, 3, []uint64{0x0, 0x0, 0x0}},
		{0, 5, []uint64{0x0, 0x0, 0x0, 0x0, 0x0}},
		{0, 8, []uint64{0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}},
		{0, 16, []uint64{0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}},
		{1, 1, []uint64{0x1}},
		{1, 2, []uint64{0x1, 0x0}},
		{1, 3, []uint64{0x1, 0x0, 0x0}},
		{1, 5, []uint64{0x1, 0x0, 0x0, 0x0, 0x0}},
		{1, 8, []uint64{0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}},
		{1, 16, []uint64{0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}},
		{2, 1, []uint64{0x2}},
		{2, 2, []uint64{0x2, 0x0}},
		{2, 3, []uint64{0x2, 0x0, 0x0}},
		{2, 5, []uint64{0x2, 0x0, 0x0, 0x0, 0x0}},
		{2, 8, []uint64{0x2, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}},
		{2, 16, []uint64{0x2, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}},
		{15, 1, []uint64{0xf}},
		{15, 2, []uint64{0x9, 0x6}},
		{15, 3, []uint64{0x7, 0x5, 0x3}},
		{15, 5, []uint64{0x6, 0x3, 0x3, 0x2, 0x1}},
		{15, 8, []uint64{0x6, 0x2, 0x2, 0x2, 0x1, 0x1, 0x1, 0x0}},
		{15, 16, []uint64{0x8, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}},
		{16, 1, []uint64{0x10}},
		{16, 2, []uint64{0xa, 0x6}},
		{16, 3, []uint64{0x8, 0x5, 0x3}},
		{16, 5, []uint64{0x7, 0x3, 0x3, 0x2, 0x1}},
		{16, 8, []uint64{0x7, 0x2, 0x2, 0x2, 0x1, 0x1, 0x1, 0x0}},
		{16, 16, []uint64{0x8, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}},
		{17, 1, []uint64{0x11}},
		{17, 2, []uint64{0xa, 0x7}},
		{17, 3, []uint64{0x8, 0x5, 0x4}},
		{17, 5, []uint64{0x6, 0x4, 0x3, 0x2, 0x2}},
		{17, 8, []uint64{0x6, 0x2, 0x2, 0x2, 0x2, 0x1, 0x1, 0x1}},
		{17, 16, []uint64{0x8, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}},
		{999, 1, []uint64{0x3e7}},
		{999, 2, []uint64{0x24a, 0x19d}},
		{999, 3, []uint64{0x1a3, 0x154, 0xf0}},
		{999, 5, []uint64{0x10c, 0xee, 0xce, 0xa8, 0x77}},
		{999, 8, []uint64{0xb0, 0xa2, 0x96, 0x88, 0x7a, 0x6a, 0x56, 0x3d}},
		{999, 16, []uint64{0x61, 0x57, 0x54, 0x50, 0x4d, 0x4a, 0x47, 0x43, 0x3f, 0x3b, 0x37, 0x32, 0x2c, 0x26, 0x1f, 0x16}},
		{1000, 1, []uint64{0x3e8}},
		{1000, 2, []uint64{0x24a, 0x19e}},
		{1000, 3, []uint64{0x1a2, 0x155, 0xf1}},
		{1000, 5, []uint64{0x10d, 0xee, 0xce, 0xa8, 0x77}},
		{1000, 8, []uint64{0xb0, 0xa2, 0x96, 0x89, 0x7a, 0x6a, 0x56, 0x3d}},
		{1000, 16, []uint64{0x61, 0x57, 0x54, 0x51, 0x4d, 0x4a, 0x47, 0x43, 0x3f, 0x3b, 0x37, 0x32, 0x2c, 0x26, 0x1f, 0x16}},
		{30000, 1, []uint64{0x7530}},
		{30000, 2, []uint64{0x44a6, 0x308a}},
		{30000, 3, []uint64{0x30f5, 0x27f8, 0x1c43}},
		{30000, 5, []uint64{0x1f46, 0x1bf5, 0x1836, 0x13c5, 0xdfa}},
		{30000, 8, []uint64{0x1459, 0x1303, 0x119a, 0x1011, 0xe5f, 0xc72, 0xa29, 0x72f}},
		{30000, 16, []uint64{0xa92, 0xa34, 0x9dc, 0x980, 0x920, 0x8bd, 0x855, 0x7e7, 0x774, 0x6f8, 0x674, 0x5e4, 0x545, 0x490, 0x3ba, 0x2a2}},
		{100000, 1, []uint64{0x186a0}},
		{100000, 2, []uint64{0xe4d3, 0xa1cd}},
		{100000, 3, []uint64{0xa32e, 0x853c, 0x5e36}},
		{100000, 5, []uint64{0x6836, 0x5d33, 0x50b7, 0x41e7, 0x2e99}},
		{100000, 8, []uint64{0x43c5, 0x3f61, 0x3aae, 0x3591, 0x2fe9, 0x297e, 0x21e0, 0x17f4}},
		{100000, 16, []uint64{0x232a, 0x2205, 0x20de, 0x1fab, 0x1e6d, 0x1d22, 0x1bc7, 0x1a5a, 0x18d8, 0x173d, 0x1584, 0x13a4, 0x1191, 0xf36, 0xc6c, 0x8c8}},
		{123456789, 1, []uint64{0x75bcd15}},
		{123456789, 2, []uint64{0x44f8151, 0x30c4bc4}},
		{123456789, 3, []uint64{0x312ef48, 0x282878b, 0x1c65642}},
		{123456789, 5, []uint64{0x1f685ab, 0x1c1782d, 0x185407f, 0x13dd2a8, 0xe0bc16}},
		{123456789, 8, []uint64{0x146c34b, 0x131a899, 0x11afc20, 0x1025423, 0xe70e61, 0xc819bb, 0xa361a2, 0x738730}},
		{123456789, 16, []uint64{0xa972a6, 0xa4112a, 0x9e80fb, 0x98bcf5, 0x92befc, 0x8c7fa6, 0x85f5cf, 0x7f15f6, 0x77d150, 0x701442, 0x67c3de, 0x5eb962, 0x54b94f, 0x495f7e, 0x3be8a8, 0x2a5ca7}},
		{2100000000000000, 1, []uint64{0x775f05a074000}},
		{2100000000000000, 2, []uint64{0x45ed0f84f9635, 0x3171f61b7a9cb}},
		{2100000000000000, 3, []uint64{0x31dda791d4af2, 0x28b71d01cf1ac, 0x1cca410cd0362}},
		{2100000000000000, 5, []uint64{0x1fd7e9ecb5727, 0x1c7b4b17dd98b, 0x18aa71fc1577e, 0x1423b913dcb0b, 0xe3da58beecc5}},
		{2100000000000000, 8, []uint64{0x14b4bef8482b4, 0x135e64d24ff12, 0x11ee94a7109c8, 0x105e9b8ea81c5, 0xea431844c651, 0xcae07dd8c7dc, 0xa5a5f7c24158, 0x75218c226328}},
		{2100000000000000, 16, []uint64{0xabcc7f74e894, 0xa657ef17f827, 0xa0b3fd1ac097, 0x9adb7c2c8917, 0x94c83a7a97b8, 0x8e72b3cfb7e6, 0x87d1a2f060c9, 0x80d95f97ae69, 0x797ae885a4a7, 0x71a25d6f588c, 0x693471d1dbce, 0x6009d882112e, 0x55e63fba7446, 0x4a641d3d4bdc, 0x3cbd7442d253, 0x2af31fdd3a23}},
	} {
		got := Payouts(c.r, c.k)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("Payouts(%d, %d) = %v, want %v", c.r, c.k, got, c.want)
		}
		var sum uint64
		for _, x := range got {
			sum += x
		}
		if sum != c.r {
			t.Errorf("Payouts(%d, %d) sum to %d", c.r, c.k, sum)
		}
	}
	if Payouts(100, 0) != nil {
		t.Fatal("no ranks, no payouts")
	}
}

func TestDerivationStrings(t *testing.T) {
	var c [32]byte
	for i := range c {
		c[i] = byte(i)
	}
	if got := DerivationPrefix(c); got != "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" {
		t.Fatalf("prefix %q", got)
	}
	for rank, want := range map[int]string{1: "AAE=", 2: "AAI=", 16: "ABA=", 256: "AQA=", 65535: "//8="} {
		if got := DerivationSuffix(rank); got != want {
			t.Errorf("suffix of %d: %q, want %q", rank, got, want)
		}
	}
}

func TestAnyoneKeyIsTheGenerator(t *testing.T) {
	_, pub := wallet.AnyoneKey()
	if !bytes.Equal(anyoneKey, pub.Compressed()) {
		t.Fatal("the anyone key is not the SDK's")
	}
}

var profile = bwallet.Profile{
	FundProtocol:   wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "race test"},
	FundKeyID:      "coin",
	FundBasket:     "race test coin",
	Version:        "race-test-1",
	LegacyPoolFile: "coins.json",
}

func newWallet(t *testing.T, name string) *bwallet.Signer {
	t.Helper()
	w, err := bwallet.Create(filepath.Join(t.TempDir(), name), profile)
	if err != nil {
		t.Fatal(err)
	}
	return w.Signer()
}

// coin is a proven parent with one output of sats to w's fund key.
func coin(t *testing.T, w *bwallet.Signer, sats uint64) mint.Input {
	t.Helper()
	lock, err := w.FundScript()
	if err != nil {
		t.Fatal(err)
	}
	tx := transaction.NewTransaction()
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: sats, LockingScript: lock})
	return mint.Input{Tx: goldentest.Proven(tx, 800), Vout: 0, Unlocker: w.FundUnlocker()}
}

// A race of n hosts that all passed, first seen in order, paying K ranks of
// r from a bounty the payer's fund key holds.
type fixture struct {
	payer  *bwallet.Signer
	hosts  []*bwallet.Signer
	bounty mint.Input
	b      Bounty
	s      Settlement
}

func newFixture(t *testing.T, n, K int, r uint64) *fixture {
	t.Helper()
	f := &fixture{payer: newWallet(t, "payer")}
	f.bounty = coin(t, f.payer, r)
	c := goldentest.Fill(0x5c)
	var cands []Candidate
	for i := 0; i < n; i++ {
		h := newWallet(t, "host"+string(rune('a'+i)))
		f.hosts = append(f.hosts, h)
		var txid [32]byte
		txid[0] = byte(i + 1)
		cands = append(cands, Candidate{Ad: &Ad{Txid: txid, Advertiser: h.Identity.Compressed()}, FirstSeen: uint64(10 + i), Passed: true})
	}
	f.b = Bounty{Txid: f.bounty.Tx.TxID().String(), Vout: 0, C: c, K: K, Payer: f.payer.IdentityHex()}
	f.s = Settle(c, r, 1, K, cands)
	if !f.s.Settled {
		t.Fatal("the fixture did not settle")
	}
	return f
}

func (f *fixture) settle(t *testing.T) *Settled {
	t.Helper()
	change, err := f.payer.FundScript()
	if err != nil {
		t.Fatal(err)
	}
	st, err := SettlementTx(context.Background(), f.payer, f.bounty, f.s, coin(t, f.payer, 5000), change, mint.DefaultFees)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// For every rank 1 to K, Find and At find exactly the output
// PaymentDestination pays, and nothing in a spend that pays another key.
func TestFindAndAtFindWhatTheSettlementPays(t *testing.T) {
	ctx := context.Background()
	for _, K := range []int{1, 2, 5, 16} {
		f := newFixture(t, K+2, K, 30000)
		st := f.settle(t)
		if len(st.Vouts) != K || len(f.s.Payees) != K {
			t.Fatalf("K=%d: %d payees", K, len(st.Vouts))
		}
		if ok, err := spv.VerifyScripts(ctx, st.Tx); err != nil || !ok {
			t.Fatalf("K=%d: the settlement's scripts do not verify: %v", K, err)
		}
		var sum uint64
		for i, py := range f.s.Payees {
			host := f.hosts[i]
			if hex.EncodeToString(py.Advertiser) != host.IdentityHex() || py.Rank != i+1 {
				t.Fatalf("K=%d: payee %d is not host %d at rank %d", K, i, i, i+1)
			}
			dest, err := f.payer.PaymentDestination(ctx, host.IdentityHex(), py.Prefix, py.Suffix)
			if err != nil {
				t.Fatal(err)
			}
			o := st.Tx.Outputs[st.Vouts[i]]
			if st.Vouts[i] != uint32(i) || o.Satoshis != py.Satoshis || !o.LockingScript.Equals(dest) {
				t.Fatalf("K=%d: output %d is not rank %d's payment", K, i, py.Rank)
			}
			sum += o.Satoshis
			got, err := f.b.Find(ctx, host, st.Tx)
			if err != nil || got == nil || got.Rank != py.Rank || got.Vout != st.Vouts[i] || got.Satoshis != py.Satoshis ||
				got.Prefix != py.Prefix || got.Suffix != py.Suffix || got.Derivation.OwnerHex != host.IdentityHex() ||
				got.Derivation.CounterpartyHex != f.payer.IdentityHex() {
				t.Fatalf("K=%d: Find for rank %d: %+v, %v", K, py.Rank, got, err)
			}
			at, err := f.b.At(ctx, host, st.Tx, py.Rank, st.Vouts[i])
			if err != nil || !reflect.DeepEqual(at, got) {
				t.Fatalf("K=%d: At for rank %d: %+v, %v", K, py.Rank, at, err)
			}
			// The same output at another rank, and another output at this
			// rank, pay this host nothing.
			if K > 1 {
				other := py.Rank%K + 1
				if _, err := f.b.At(ctx, host, st.Tx, other, st.Vouts[i]); !errors.Is(err, ErrNotPaid) {
					t.Fatalf("K=%d: rank %d's output at rank %d: %v", K, py.Rank, other, err)
				}
				if _, err := f.b.At(ctx, host, st.Tx, py.Rank, st.Vouts[other-1]); !errors.Is(err, ErrNotPaid) {
					t.Fatalf("K=%d: another output at rank %d: %v", K, py.Rank, err)
				}
			}
			// The derived key spends it.
			spend := transaction.NewTransaction()
			spend.AddInputFromTx(st.Tx, got.Vout, host.DerivedUnlocker(got.Derivation))
			spend.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: dest})
			if err := spend.Sign(); err != nil {
				t.Fatalf("K=%d: the payee cannot sign for rank %d: %v", K, py.Rank, err)
			}
		}
		if sum != 30000 {
			t.Fatalf("K=%d: the payouts sum to %d", K, sum)
		}
		// A host that was not paid finds nothing, with no error.
		for _, h := range f.hosts[K:] {
			if got, err := f.b.Find(ctx, h, st.Tx); err != nil || got != nil {
				t.Fatalf("K=%d: an unpaid host found %+v, %v", K, got, err)
			}
		}
		// Another race's commitment, or another payer, finds nothing.
		wrong := f.b
		wrong.C[0] ^= 1
		if got, err := wrong.Find(ctx, f.hosts[0], st.Tx); err != nil || got != nil {
			t.Fatalf("K=%d: another commitment found %+v, %v", K, got, err)
		}
		wrong = f.b
		wrong.Payer = f.hosts[1].IdentityHex()
		if got, err := wrong.Find(ctx, f.hosts[0], st.Tx); err != nil || got != nil {
			t.Fatalf("K=%d: another payer found %+v, %v", K, got, err)
		}
		// A K below the rank hides the rank.
		if K > 1 {
			low := f.b
			low.K = K - 1
			if got, err := low.Find(ctx, f.hosts[K-1], st.Tx); err != nil || got != nil {
				t.Fatalf("K=%d: a rank past K found %+v, %v", K, got, err)
			}
			if _, err := low.At(ctx, f.hosts[K-1], st.Tx, K, st.Vouts[K-1]); !errors.Is(err, ErrRank) {
				t.Fatalf("K=%d: a rank past K at: %v", K, err)
			}
		}
	}
}

func TestSpendsAndNotSpend(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, 2, 2, 1000)
	st := f.settle(t)
	if !f.b.Spends(st.Tx) || f.b.Spends(nil) {
		t.Fatal("the settlement spends the bounty")
	}
	up := f.b
	up.Txid = strings.ToUpper(f.b.Txid)
	if !up.Spends(st.Tx) {
		t.Fatal("a txid is compared in either case")
	}
	for _, other := range []Bounty{{Txid: f.b.Txid, Vout: 1, C: f.b.C, K: 2, Payer: f.b.Payer},
		{Txid: hex.EncodeToString(bytes.Repeat([]byte{7}, 32)), C: f.b.C, K: 2, Payer: f.b.Payer}} {
		if other.Spends(st.Tx) {
			t.Fatal("another outpoint is not the bounty")
		}
		if _, err := other.Find(ctx, f.hosts[0], st.Tx); !errors.Is(err, ErrNotSpend) {
			t.Fatalf("Find on another outpoint: %v", err)
		}
		if _, err := other.At(ctx, f.hosts[0], st.Tx, 1, 0); !errors.Is(err, ErrNotSpend) {
			t.Fatalf("At on another outpoint: %v", err)
		}
	}
	if _, err := f.b.At(ctx, f.hosts[0], st.Tx, 1, 99); !errors.Is(err, ErrNotPaid) {
		t.Fatalf("an output out of range: %v", err)
	}
}

func TestCheckFields(t *testing.T) {
	b := Bounty{C: goldentest.Fill(9), K: 3, Payer: "02" + hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))}
	p := DerivationPrefix(b.C)
	for _, c := range []struct {
		rank           int
		prefix, suffix string
		sender         string
		want           error
	}{
		{1, p, DerivationSuffix(1), b.Payer, nil},
		{3, p, DerivationSuffix(3), "02" + hex.EncodeToString(bytes.Repeat([]byte{0xAB}, 32)), nil},
		{3, p, DerivationSuffix(3), "02ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB", nil},
		{0, p, DerivationSuffix(0), b.Payer, ErrRank},
		{4, p, DerivationSuffix(4), b.Payer, ErrRank},
		{-1, p, DerivationSuffix(1), b.Payer, ErrRank},
		{1, p + "=", DerivationSuffix(1), b.Payer, ErrPrefix},
		{1, "", DerivationSuffix(1), b.Payer, ErrPrefix},
		{1, p, DerivationSuffix(2), b.Payer, ErrSuffix},
		{2, p, "AAI", b.Payer, ErrSuffix},
		{1, p, DerivationSuffix(1), "03" + b.Payer[2:], ErrSender},
		{1, p, DerivationSuffix(1), "", ErrSender},
	} {
		err := b.CheckFields(c.rank, c.prefix, c.suffix, c.sender)
		if c.want == nil && err != nil || c.want != nil && (!errors.Is(err, c.want) || !errors.Is(err, ErrFields)) {
			t.Errorf("CheckFields(%d, %q, %q, %.8s) = %v, want %v", c.rank, c.prefix, c.suffix, c.sender, err, c.want)
		}
	}
	// A K no suffix can say is held to the two bytes of a rank.
	big := Bounty{C: b.C, K: 1 << 20, Payer: b.Payer}
	if err := big.CheckFields(MaxK+1, p, DerivationSuffix(MaxK+1), b.Payer); !errors.Is(err, ErrRank) {
		t.Fatalf("a rank past two bytes: %v", err)
	}
}

func TestSettlementTxRefusals(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, 3, 2, 30000)
	change, _ := f.payer.FundScript()
	fee := coin(t, f.payer, 5000)
	if _, err := SettlementTx(ctx, f.payer, f.bounty, Settlement{}, fee, change, mint.DefaultFees); err == nil {
		t.Fatal("a decision that did not settle")
	}
	short := f.s
	short.Payees = append([]Payee(nil), f.s.Payees...)
	short.Payees[0].Satoshis--
	if _, err := SettlementTx(ctx, f.payer, f.bounty, short, fee, change, mint.DefaultFees); !errors.Is(err, ErrPayouts) {
		t.Fatalf("payouts below the bounty: %v", err)
	}
	short.Payees[0].Satoshis += 2
	if _, err := SettlementTx(ctx, f.payer, f.bounty, short, fee, change, mint.DefaultFees); !errors.Is(err, ErrPayouts) {
		t.Fatalf("payouts above the bounty: %v", err)
	}
	if _, err := SettlementTx(ctx, f.payer, mint.Input{Tx: f.bounty.Tx, Vout: 4, Unlocker: f.bounty.Unlocker}, f.s, fee, change, mint.DefaultFees); err == nil {
		t.Fatal("a bounty out of range")
	}
	// A fee coin that cannot pay: the bounty is never what pays the fee.
	if _, err := SettlementTx(ctx, f.payer, f.bounty, f.s, coin(t, f.payer, 50), change, mint.DefaultFees); !errors.Is(err, mint.ErrInsufficient) {
		t.Fatalf("a fee coin below the fee: %v", err)
	}
	// The fee is the coin's alone, at policy: the floor here.
	st := f.settle(t)
	var in uint64
	for _, i := range st.Tx.Inputs {
		in += i.SourceTxOutput().Satoshis
	}
	if got := in - st.Tx.TotalOutputSatoshis(); got != 100 {
		t.Fatalf("fee %d", got)
	}
	if len(st.Tx.Outputs) != 3 || st.Tx.Outputs[2].Satoshis != 4900 || !st.Tx.Outputs[2].LockingScript.Equals(change) {
		t.Fatal("change last")
	}
}

func TestReclaimTx(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, 1, 1, 30000)
	change, _ := f.payer.FundScript()
	tx, err := ReclaimTx(f.bounty, nil, change, mint.DefaultFees)
	if err != nil || len(tx.Inputs) != 1 || len(tx.Outputs) != 1 || tx.Outputs[0].Satoshis != 29900 || !f.b.Spends(tx) {
		t.Fatalf("a bounty that pays its own fee: %v", err)
	}
	if ok, err := spv.VerifyScripts(ctx, tx); err != nil || !ok {
		t.Fatalf("scripts: %v", err)
	}
	// It pays no host.
	if got, err := f.b.Find(ctx, f.hosts[0], tx); err != nil || got != nil {
		t.Fatalf("a reclaim paid %+v, %v", got, err)
	}
	small := newFixture(t, 1, 1, 120)
	if _, err := ReclaimTx(small.bounty, nil, change, mint.DefaultFees); !errors.Is(err, mint.ErrInsufficient) {
		t.Fatalf("a bounty too small for its fee: %v", err)
	}
	fee := coin(t, small.payer, 5000)
	sc, _ := small.payer.FundScript()
	tx, err = ReclaimTx(small.bounty, &fee, sc, mint.DefaultFees)
	if err != nil || len(tx.Inputs) != 2 || len(tx.Outputs) != 1 || tx.Outputs[0].Satoshis != 120+5000-100 {
		t.Fatalf("a reclaim with a coin: %v", err)
	}
}

func TestSameEffect(t *testing.T) {
	f := newFixture(t, 2, 2, 30000)
	a := f.settle(t).Tx
	// The same transaction with other unlocking scripts.
	b, err := transaction.NewTransactionFromBytes(a.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range b.Inputs {
		s := append(*in.UnlockingScript, 0x00)
		in.UnlockingScript = &s
	}
	if b.TxID().String() == a.TxID().String() || !SameEffect(a, b) || !SameEffect(b, a) {
		t.Fatal("a re-encoding has the same effect")
	}
	c, _ := transaction.NewTransactionFromBytes(a.Bytes())
	c.Outputs[0].Satoshis++
	d, _ := transaction.NewTransactionFromBytes(a.Bytes())
	d.Inputs[0], d.Inputs[1] = d.Inputs[1], d.Inputs[0]
	e, _ := transaction.NewTransactionFromBytes(a.Bytes())
	e.Outputs = e.Outputs[:len(e.Outputs)-1]
	g, _ := transaction.NewTransactionFromBytes(a.Bytes())
	g.Inputs[1].SourceTxOutIndex++
	// What a signature covers and a re-encoding cannot change.
	h, _ := transaction.NewTransactionFromBytes(a.Bytes())
	h.LockTime++
	j, _ := transaction.NewTransactionFromBytes(a.Bytes())
	j.Inputs[0].SequenceNumber--
	k, _ := transaction.NewTransactionFromBytes(a.Bytes())
	k.Version++
	l, _ := transaction.NewTransactionFromBytes(a.Bytes())
	l.Outputs[0] = nil
	for i, x := range []*transaction.Transaction{c, d, e, g, h, j, k, l, nil} {
		if SameEffect(a, x) {
			t.Errorf("case %d: a different transaction has the same effect", i)
		}
	}
}

// Settle: the first K live passed candidates by rank; a cancelled one is
// dropped and the next fills in; nothing under t.
func TestSettle(t *testing.T) {
	c := goldentest.Fill(1)
	ad := func(i byte, spent bool) *Ad {
		return &Ad{Txid: [32]byte{i}, Advertiser: []byte{2, i}, Spent: spent}
	}
	cands := []Candidate{
		{Ad: ad(1, false), FirstSeen: 5, Passed: true},
		{Ad: ad(2, true), FirstSeen: 1, Passed: true},   // cancelled
		{Ad: ad(3, false), FirstSeen: 2, Passed: false}, // did not pass
		{Ad: ad(4, false), FirstSeen: 3, Passed: true},
		{Ad: ad(5, false), FirstSeen: 4, Passed: true},
		{Ad: &Ad{Txid: [32]byte{6}, Advertiser: anyoneKey}, FirstSeen: 0, Passed: true},
	}
	s := Settle(c, 20, 2, 2, cands)
	if !s.Settled || len(s.Payees) != 2 || len(s.Dropped) != 1 || s.Dropped[0][1] != 2 {
		t.Fatalf("%+v", s)
	}
	if s.Payees[0].Advertiser[1] != 4 || s.Payees[0].Rank != 1 || s.Payees[0].Satoshis+s.Payees[1].Satoshis != 20 ||
		s.Payees[1].Advertiser[1] != 5 || s.Payees[1].Suffix != DerivationSuffix(2) || s.Payees[0].Prefix != DerivationPrefix(c) {
		t.Fatalf("%+v", s.Payees)
	}
	// A K that is no count pays nobody, whatever t says.
	for _, k := range []int{0, -1} {
		if got := Settle(c, 20, 0, k, cands); got.Settled || len(got.Payees) != 0 || len(got.Dropped) != 0 {
			t.Fatalf("K %d: %+v", k, got)
		}
	}
	if got := Settle(c, 20, 2, MaxK+5, cands); !got.Settled || len(got.Payees) != 3 {
		t.Fatalf("K above the most ranks: %+v", got)
	}
	if got := Settle(c, 20, 4, 4, cands); got.Settled || len(got.Payees) != 0 {
		t.Fatal("fewer than t live passed candidates settle nothing")
	}
	// A payout of 0 gets no output and keeps its rank number.
	z := Settle(c, 1, 1, 3, cands)
	if !z.Settled || len(z.Payees) != 1 || z.Payees[0].Rank != 1 || z.Payees[0].Satoshis != 1 {
		t.Fatalf("%+v", z)
	}
	// A renewal keeps an advertisement live.
	renewed := &Ad{Txid: [32]byte{9}, Advertiser: []byte{2, 9}, Expiry: 10, Spent: true,
		SpentBy: []*Ad{{Advertiser: []byte{2, 9}, Expiry: 20}}}
	if !renewed.Live() {
		t.Fatal("a renewal is live")
	}
	renewed.SpentBy[0].Expiry = 10
	if renewed.Live() {
		t.Fatal("a successor that does not extend is a cancel")
	}
}
