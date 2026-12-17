package principal

import (
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/contextkey"
)

// fakeChain stands in for borg's client: chains under keys in halls, hosts
// that may withhold, and a tip the test moves.
type fakeChain struct {
	mu       sync.Mutex
	tip      uint32
	hosts    int
	next     byte
	chains   map[Origin]*fakeOrg
	withheld map[Origin]bool
	closes   []Origin
	admits   int
	commits  []fakeCommit
	// gate, when set, holds every Origins call until it is closed.
	gate chan struct{}
	// barrier, when set, holds Origins calls until that many wait.
	barrier, waiting int
	release          chan struct{}
}

type fakeOrg struct {
	hall    string
	root    string
	members int
	tokens  int
	pages   int
	closed  bool
	minted  uint32
	signers []string
}

type fakeCommit struct {
	origin Origin
	height uint32
	device string
	n      int
}

func newFake(tip uint32) *fakeChain {
	return &fakeChain{tip: tip, hosts: 2, chains: map[Origin]*fakeOrg{}, withheld: map[Origin]bool{}}
}

func hexKey(k *ec.PublicKey) string { return hex.EncodeToString(k.Compressed()) }

func (f *fakeChain) add(org *fakeOrg) Origin {
	f.next++
	var o Origin
	o[0], o[35] = f.next, f.next
	f.chains[o] = org
	return o
}

func (f *fakeChain) firstUse(c *fakeOrg) bool {
	return !c.closed && c.members == 1 && c.pages == 0 && len(c.signers) == 1
}

func (f *fakeChain) Origins(ctx context.Context, hall string, root, device *ec.PublicKey) (Answer, error) {
	f.mu.Lock()
	g := f.gate
	f.mu.Unlock()
	if g != nil {
		<-g
	}
	if err := ctx.Err(); err != nil {
		return Answer{}, err
	}
	f.mu.Lock()
	a := Answer{Hosts: f.hosts}
	for o, c := range f.chains {
		if c.hall != hall || c.root != hexKey(root) || f.withheld[o] {
			continue
		}
		has := false
		for _, s := range c.signers {
			has = has || s == hexKey(device)
		}
		var depth uint32
		if f.tip >= c.minted {
			depth = f.tip - c.minted + 1
		}
		a.Candidates = append(a.Candidates, Candidate{Origin: o, Members: c.members, Tokens: c.tokens,
			Closed: c.closed, FirstUse: f.firstUse(c), Depth: depth, HasDevice: has})
	}
	// The answer is taken; with a barrier, it is given only when that many
	// callers hold one, so they all heard the same.
	if f.barrier > 0 {
		f.waiting++
		r := f.release
		if f.waiting == f.barrier {
			f.barrier = 0
			close(r)
		}
		f.mu.Unlock()
		<-r
		return a, nil
	}
	f.mu.Unlock()
	return a, nil
}

func (f *fakeChain) Mint(_ context.Context, m Mint) (Origin, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.add(&fakeOrg{hall: m.Hall, root: m.Root.Hex(), members: 1, tokens: 1, minted: f.tip + 1,
		signers: []string{hexKey(m.Device)}}), nil
}

func (f *fakeChain) Admit(_ context.Context, hall string, o Origin, root *contextkey.Key, device *ec.PublicKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.chains[o]
	if c == nil || c.closed || c.root != root.Hex() || c.hall != hall {
		return errors.New("fake: no such open chain under this root")
	}
	f.admits++
	c.members++
	c.tokens++
	c.signers = append(c.signers, hexKey(device))
	return nil
}

func (f *fakeChain) Close(_ context.Context, hall string, o Origin, root *contextkey.Key) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.chains[o]
	if c == nil || c.root != root.Hex() {
		return errors.New("fake: no such chain under this root")
	}
	c.closed, c.signers = true, nil
	c.tokens++
	f.closes = append(f.closes, o)
	return nil
}

func (f *fakeChain) Position(_ context.Context, _ string, o Origin, device *ec.PublicKey) (int, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.chains[o]
	if c == nil {
		return 0, false, nil
	}
	for i, s := range c.signers {
		if s == hexKey(device) {
			return i, true, nil
		}
	}
	return 0, false, nil
}

func (f *fakeChain) Commit(_ context.Context, _ string, o Origin, device *ec.PrivateKey, es []Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.chains[o]
	if c == nil || c.closed {
		return errors.New("fake: commit to no open chain")
	}
	c.pages++
	c.tokens++
	f.commits = append(f.commits, fakeCommit{origin: o, height: f.tip, device: hexKey(device.PubKey()), n: len(es)})
	return nil
}

func (f *fakeChain) Root(_ context.Context, _ string, o Origin) (*ec.PublicKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.chains[o]
	if c == nil {
		return nil, errors.New("fake: no chain")
	}
	raw, _ := hex.DecodeString(c.root)
	return ec.PublicKeyFromBytes(raw)
}

func (f *fakeChain) Height(context.Context) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tip, nil
}

func (f *fakeChain) setTip(h uint32) {
	f.mu.Lock()
	f.tip = h
	f.mu.Unlock()
}

func testWallet(t *testing.T, h string) *wallet.ProtoWallet {
	t.Helper()
	raw, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ec.PrivateKeyFromBytes(raw)
	w, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

const rootOne = "0000000000000000000000000000000000000000000000000000000000000001"

func ensure(t *testing.T, w contextkey.Wallet, home string, c Chain, notify func(Notice)) *Principal {
	t.Helper()
	p, err := Ensure(context.Background(), Options{Wallet: w, Originator: "test.local", Home: home, Chain: c, Notify: notify})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func step(t *testing.T, p *Principal) {
	t.Helper()
	if err := p.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func entry(t *testing.T, unit string) Entry {
	t.Helper()
	k, _ := ec.NewPrivateKey()
	return Entry{App: "bdns", Unit: unit, Key: k.PubKey().Compressed(), Label: "bdns/zone/" + unit, Added: 1}
}
