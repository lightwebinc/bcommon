package principal

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/contextkey"
)

type vectorFile struct {
	Suffix []struct {
		Blocks []string `json:"blocks"`
		Suffix *string  `json:"suffix"`
	} `json:"suffix"`
	Principals []struct {
		Root, Name, HMAC, Hall, Principal, Recovery string
	} `json:"principals"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "principal-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestFrozen(t *testing.T) {
	if HallProtocol.SecurityLevel != 2 || HallProtocol.Protocol != "borg principal hall" ||
		HallMessage != "borg principal hall v2\n" || HallName != "org" || SuffixLen != 10 ||
		GridBlocks != 36 || FirstUseDepth != 6 || DefaultName != "default" {
		t.Fatal("a frozen principal value changed: every derived hall moves")
	}
}

// The suffix mapping against fixed HMAC outputs.
func TestSuffixVectors(t *testing.T) {
	for i, v := range loadVectors(t).Suffix {
		var blocks [][]byte
		for _, h := range v.Blocks {
			b, err := hex.DecodeString(h)
			if err != nil {
				t.Fatal(err)
			}
			blocks = append(blocks, b)
		}
		n := 0
		next := func([]byte) ([]byte, error) {
			n++
			if n >= len(blocks) {
				return nil, errors.New("no more blocks")
			}
			return blocks[n], nil
		}
		got, err := Suffix(blocks[0], next)
		switch {
		case v.Suffix == nil && err == nil:
			t.Errorf("%d: %q, want a refusal", i, got)
		case v.Suffix != nil && (err != nil || got != *v.Suffix):
			t.Errorf("%d: %q %v, want %q", i, got, err, *v.Suffix)
		}
	}
}

// Every byte 0 to 233 maps evenly; 234 to 255 are skipped.
func TestSuffixEven(t *testing.T) {
	counts := map[byte]int{}
	for b := 0; b < 256; b++ {
		s, err := Suffix(append([]byte{byte(b)}, make([]byte, 9)...), nil)
		if b >= 234 {
			if err == nil {
				t.Fatalf("byte %d kept", b)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		counts[s[0]]++
	}
	for c := byte('a'); c <= 'z'; c++ {
		if counts[c] != 9 {
			t.Fatalf("%c: %d of 234", c, counts[c])
		}
	}
}

// The second HMAC is over the first block, under the same protocol and key
// id: checked by a wallet whose first block is all skipped bytes.
func TestHallSecondHMAC(t *testing.T) {
	w := &chainedHMAC{first: make([]byte, 32)}
	for i := range w.first {
		w.first[i] = 0xf0
	}
	h, err := Hall(context.Background(), w, "test.local", "default")
	if err != nil {
		t.Fatal(err)
	}
	if h != "org_bbbbbbbbbb" || len(w.calls) != 2 || string(w.calls[0]) != HallMessage || hex.EncodeToString(w.calls[1]) != hex.EncodeToString(w.first) {
		t.Fatalf("%s %d calls", h, len(w.calls))
	}
}

type chainedHMAC struct {
	first []byte
	calls [][]byte
}

func (c *chainedHMAC) CreateHMAC(_ context.Context, a wallet.CreateHMACArgs, _ string) (*wallet.CreateHMACResult, error) {
	if a.ProtocolID != HallProtocol || a.KeyID != "default" || a.Counterparty.Type != wallet.CounterpartyTypeSelf {
		return nil, errors.New("wrong derivation")
	}
	c.calls = append(c.calls, append([]byte(nil), a.Data...))
	var out [32]byte
	if len(c.calls) == 1 {
		copy(out[:], c.first)
	} else {
		for i := range out {
			out[i] = 1
		}
	}
	return &wallet.CreateHMACResult{HMAC: out}, nil
}

// The hall and the labels from real wallets: a restored wallet derives
// the same hall; an observer holding only the principal key cannot.
func TestPrincipalVectors(t *testing.T) {
	ctx := context.Background()
	for _, v := range loadVectors(t).Principals {
		w := testWallet(t, v.Root)
		res, err := w.CreateHMAC(ctx, wallet.CreateHMACArgs{EncryptionArgs: wallet.EncryptionArgs{ProtocolID: HallProtocol,
			KeyID: v.Name, Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeSelf}}, Data: []byte(HallMessage)}, "x")
		if err != nil || hex.EncodeToString(res.HMAC[:]) != v.HMAC {
			t.Errorf("%s/%s hmac %x", v.Root[:4], v.Name, res.HMAC)
		}
		p, err := Ensure(ctx, Options{Wallet: w, Originator: "x", Name: v.Name, Home: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		if p.Hall != v.Hall || p.Root.Hex() != v.Principal || hexKey(p.Recovery) != v.Recovery {
			t.Errorf("%s/%s: %s %s %s", v.Root[:4], v.Name, p.Hall, p.Root.Hex(), hexKey(p.Recovery))
		}
		if p.Root.Label != "borg/principal/"+v.Name {
			t.Errorf("label %s", p.Root.Label)
		}
	}
}

func TestLabels(t *testing.T) {
	if l, _ := contextkey.BorgPrincipal("default"); l != "borg/principal/default" {
		t.Fatal(l)
	}
	if l, _ := contextkey.BorgRecovery("work"); l != "borg/recovery/work" {
		t.Fatal(l)
	}
	for _, bad := range []string{"", "Default", "a/b", "-x", "x-"} {
		if CheckName(bad) == nil {
			t.Errorf("%q admitted", bad)
		}
	}
}

func TestEntryBounds(t *testing.T) {
	ok := entry(t, "example.com")
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	long := string(make([]byte, 129))
	for name, e := range map[string]Entry{
		"no app":      {Unit: ok.Unit, Key: ok.Key, Label: ok.Label},
		"long app":    {App: "seventeen-bytes-x", Unit: ok.Unit, Key: ok.Key, Label: ok.Label},
		"long unit":   {App: "bdns", Unit: long, Key: ok.Key, Label: ok.Label},
		"short key":   {App: "bdns", Unit: ok.Unit, Key: ok.Key[:32], Label: ok.Label},
		"bad label":   {App: "bdns", Unit: ok.Unit, Key: ok.Key, Label: "BDNS/zone"},
		"not a point": {App: "bdns", Unit: ok.Unit, Key: append([]byte{0x02}, make([]byte, 32)...), Label: ok.Label},
	} {
		if !errors.Is(e.Check(), ErrEntry) {
			t.Errorf("%s admitted", name)
		}
	}
}

func TestDue(t *testing.T) {
	for _, c := range []struct {
		tip      uint32
		pos      int
		queuedAt uint32
		due      bool
	}{
		{35, 0, 10, false}, // no grid point since
		{36, 0, 10, true},
		{36, 0, 36, false}, // queued after the grid block
		{36, 1, 10, false}, // the second device waits a block
		{37, 1, 10, true},
		{40, 2, 37, false}, // waits for 72
		{72, 2, 37, false},
		{74, 2, 37, true},
		{5, 0, 0, false}, // height 0 is no grid point
	} {
		if got := Due(c.tip, c.pos, c.queuedAt); got != c.due {
			t.Errorf("Due(%d, %d, %d) = %v", c.tip, c.pos, c.queuedAt, got)
		}
	}
}

func TestBestAndClosable(t *testing.T) {
	o := func(b byte) Origin { var x Origin; x[0] = b; return x }
	cs := []Candidate{
		{Origin: o(3), Members: 1, Tokens: 1, FirstUse: true, Depth: 6},
		{Origin: o(2), Members: 1, Tokens: 1, FirstUse: true, Depth: 6},
		{Origin: o(1), Members: 5, Tokens: 9, Closed: true},
		{Origin: o(4), Members: 1, Tokens: 1, FirstUse: true, Depth: 5},
	}
	b, _ := Best(cs)
	if b.Origin != o(2) {
		t.Fatalf("best %v: equal state goes to the lower origin, a closed chain to none", b.Origin)
	}
	cl := Closable(cs)
	if len(cl) != 1 || cl[0].Origin != o(3) {
		t.Fatalf("closable %v: only the 6-deep first-use chain below the best", cl)
	}
	if _, ok := Best(cs[2:3]); ok {
		t.Fatal("a closed chain is no best")
	}
}

// Ensure returns before any host or block answers.
func TestEnsureDoesNotWait(t *testing.T) {
	f := newFake(100)
	f.gate = make(chan struct{})
	done := make(chan *Principal, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		p, err := Ensure(ctx, Options{Wallet: testWallet(t, rootOne), Home: t.TempDir(), Chain: f, Interval: time.Millisecond})
		if err != nil {
			t.Error(err)
		}
		done <- p
	}()
	select {
	case p := <-done:
		if _, _, ok := p.Organization(); ok {
			t.Fatal("an organization before any host answered")
		}
		if err := p.Record(entry(t, "a.example")); err != nil {
			t.Fatal(err)
		}
		cancel()
		close(f.gate)
		<-p.Stopped()
	case <-time.After(5 * time.Second):
		t.Fatal("Ensure waited on the chain")
	}
}

func TestTooFewHosts(t *testing.T) {
	f := newFake(100)
	f.hosts = 1
	p := ensure(t, testWallet(t, rootOne), t.TempDir(), f, nil)
	if err := p.Step(context.Background()); !errors.Is(err, ErrTooFewHosts) {
		t.Fatalf("%v", err)
	}
	if len(f.chains) != 0 {
		t.Fatal("minted on one host's none")
	}
}

// Two devices sharing a wallet mint at once; once both chains are 6 deep
// they settle on one, close the other, and each holds its own device key.
func TestTwoDevicesMintAtOnce(t *testing.T) {
	f := newFake(100)
	w := testWallet(t, rootOne)
	a := ensure(t, w, t.TempDir(), f, nil)
	b := ensure(t, w, t.TempDir(), f, nil)
	if hexKey(a.Device()) == hexKey(b.Device()) {
		t.Fatal("two devices, one device key")
	}
	// Both ask before either mints: both hear none.
	f.barrier, f.release = 2, make(chan struct{})
	var wg sync.WaitGroup
	for _, p := range []*Principal{a, b} {
		wg.Add(1)
		go func(p *Principal) { defer wg.Done(); step(t, p) }(p)
	}
	wg.Wait()
	if len(f.chains) != 2 {
		t.Fatalf("%d chains", len(f.chains))
	}
	_, oa, _ := a.Organization()
	_, ob, _ := b.Organization()
	if oa == ob {
		t.Fatal("one chain from a race")
	}
	// Not yet 6 deep: nothing closes.
	step(t, a)
	step(t, b)
	if len(f.closes) != 0 {
		t.Fatal("closed before 6 blocks")
	}
	f.setTip(106)
	step(t, a)
	step(t, b)
	step(t, a)
	_, oa, _ = a.Organization()
	_, ob, _ = b.Organization()
	if oa != ob || len(f.closes) != 1 || f.chains[oa].closed {
		t.Fatalf("not settled: %v %v closes %d", oa, ob, len(f.closes))
	}
	for _, p := range []*Principal{a, b} {
		if _, ok, _ := f.Position(context.Background(), "", oa, p.Device()); !ok {
			t.Fatal("a device is not a signer of the kept chain")
		}
	}
}

// A restored wallet with an empty home derives the same hall, finds its
// organization and admits the new device: it does not mint.
func TestRestoredWallet(t *testing.T) {
	f := newFake(100)
	a := ensure(t, testWallet(t, rootOne), t.TempDir(), f, nil)
	step(t, a)
	_, oa, _ := a.Organization()
	r := ensure(t, testWallet(t, rootOne), t.TempDir(), f, nil)
	if r.Hall != a.Hall {
		t.Fatal("a restored wallet derives another hall")
	}
	step(t, r)
	_, or, ok := r.Organization()
	if !ok || or != oa || len(f.chains) != 1 || f.admits != 1 {
		t.Fatalf("restored: %v chains %d admits %d", or, len(f.chains), f.admits)
	}
}

// Hosts answer none, the device mints and uses its chain, and later a host
// reveals an older chain with more state: a notice, never a closure of a
// chain beyond first-use.
func TestLateChainIsANotice(t *testing.T) {
	f := newFake(100)
	w := testWallet(t, rootOne)
	var notices []Notice
	p := ensure(t, w, t.TempDir(), f, func(n Notice) { notices = append(notices, n) })
	hidden := f.add(&fakeOrg{hall: p.Hall, root: p.Root.Hex(), members: 4, tokens: 12, pages: 2, minted: 10, signers: []string{"x", "y"}})
	f.withheld[hidden] = true
	// A closed chain under the key is nothing to tell.
	f.add(&fakeOrg{hall: p.Hall, root: p.Root.Hex(), members: 1, tokens: 3, closed: true, minted: 20})
	step(t, p)
	_, mine, _ := p.Organization()
	if mine == hidden {
		t.Fatal("found a withheld chain")
	}
	// The device's chain moves beyond first-use: it commits a page.
	if err := p.Record(entry(t, "a.example")); err != nil {
		t.Fatal(err)
	}
	f.setTip(108)
	step(t, p)
	f.setTip(144)
	step(t, p)
	if f.chains[mine].pages != 1 {
		t.Fatalf("pages %d", f.chains[mine].pages)
	}
	delete(f.withheld, hidden)
	step(t, p)
	step(t, p)
	_, now, _ := p.Organization()
	if now != mine || len(f.closes) != 0 {
		t.Fatalf("moved or closed: %v closes %d", now, len(f.closes))
	}
	if len(notices) != 1 || notices[0].Kind != "other-chain" || notices[0].Origin != hidden {
		t.Fatalf("notices %v", notices)
	}
}

// The same reveal while the device's chain is still in first-use state:
// the device moves over and its own first-use chain is closed; the revealed
// chain never is.
func TestLateChainTakesAFirstUseChain(t *testing.T) {
	f := newFake(100)
	p := ensure(t, testWallet(t, rootOne), t.TempDir(), f, nil)
	hidden := f.add(&fakeOrg{hall: p.Hall, root: p.Root.Hex(), members: 4, tokens: 12, pages: 2, minted: 10, signers: []string{"x", "y"}})
	f.withheld[hidden] = true
	step(t, p)
	_, mine, _ := p.Organization()
	delete(f.withheld, hidden)
	f.setTip(110)
	step(t, p)
	_, now, _ := p.Organization()
	if now != hidden || !f.chains[mine].closed || f.chains[hidden].closed {
		t.Fatalf("now %v, mine closed %v", now, f.chains[mine].closed)
	}
}

// The queue outlives the process: Record, a new Ensure on the same home,
// and the entries are still there and are committed on the grid.
func TestQueueSurvivesRestart(t *testing.T) {
	f := newFake(100)
	w := testWallet(t, rootOne)
	dir := t.TempDir()
	p := ensure(t, w, dir, f, nil)
	step(t, p)
	for _, u := range []string{"a.example", "b.example", "c.example"} {
		if err := p.Record(entry(t, u)); err != nil {
			t.Fatal(err)
		}
	}
	// A torn last line, as from a crash mid-append.
	fh, _ := os.OpenFile(filepath.Join(dir, "borg-queue-default.json"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = fh.WriteString(`{"entry":{"app":`)
	_ = fh.Close()
	q := ensure(t, w, dir, f, nil)
	if hexKey(q.Device()) != hexKey(p.Device()) {
		t.Fatal("a restart made a new device key")
	}
	es, err := q.Queued()
	if err != nil || len(es) != 3 {
		t.Fatalf("%d queued, %v", len(es), err)
	}
	f.setTip(144)
	step(t, q)
	if es, _ := q.Queued(); len(es) != 0 || len(f.commits) != 1 || f.commits[0].n != 3 {
		t.Fatalf("queued %d commits %v", len(es), f.commits)
	}
	if done, _ := q.Committed(); len(done) != 3 {
		t.Fatalf("committed copy %d", len(done))
	}
	if err := q.Recommit(context.Background()); err != nil || len(f.commits) != 2 {
		t.Fatalf("recommit %v", err)
	}
}

// Three devices of one principal commit on the grid, each in its own block
// after it, and an entry recorded after a grid point waits for the next.
func TestThreeDeviceGrid(t *testing.T) {
	f := newFake(100)
	w := testWallet(t, rootOne)
	var ps []*Principal
	for i := 0; i < 3; i++ {
		p := ensure(t, w, t.TempDir(), f, nil)
		step(t, p)
		ps = append(ps, p)
	}
	_, o, _ := ps[0].Organization()
	if len(f.chains) != 1 || len(f.chains[o].signers) != 3 {
		t.Fatalf("chains %d", len(f.chains))
	}
	f.setTip(110)
	for i, p := range ps {
		step(t, p) // learns the tip
		if err := p.Record(entry(t, string(rune('a'+i))+".example")); err != nil {
			t.Fatal(err)
		}
	}
	for h := uint32(110); h <= 150; h++ {
		f.setTip(h)
		for _, p := range ps {
			step(t, p)
		}
	}
	if len(f.commits) != 3 {
		t.Fatalf("commits %v", f.commits)
	}
	for i, c := range f.commits {
		pos, _, _ := f.Position(context.Background(), "", o, ps[i].Device())
		if c.height != 144+uint32(pos) || c.device != hexKey(ps[i].Device()) {
			t.Errorf("device %d (position %d) committed at %d", i, pos, c.height)
		}
	}
}

// A paired device with its own wallet uses the carried organization and
// its member key, and never mints.
func TestPairing(t *testing.T) {
	f := newFake(100)
	a := ensure(t, testWallet(t, rootOne), t.TempDir(), f, nil)
	step(t, a)
	hall, o, _ := a.Organization()
	dir := t.TempDir()
	if err := Pair(dir, "", Code(hall, o)); err != nil {
		t.Fatal(err)
	}
	other := testWallet(t, "4242424242424242424242424242424242424242424242424242424242424242")
	d := ensure(t, other, dir, f, nil)
	if d.Hall == hall {
		t.Fatal("another wallet derived the same hall")
	}
	if d.Device() != nil {
		t.Fatal("a member key before the root key was read")
	}
	step(t, d)
	ml, _ := contextkey.BorgMember(a.Root.Public)
	mk, _ := contextkey.Derive(context.Background(), other, "x", ml)
	if hexKey(d.Device()) != mk.Hex() {
		t.Fatal("a paired device's key is not its member key")
	}
	if h, got, _ := d.Organization(); got != o || h != hall || len(f.chains) != 1 {
		t.Fatal("a paired device moved or minted")
	}
	if _, _, err := ParseCode("org_abc"); err == nil {
		t.Fatal("a code without an origin")
	}
}

// An entry recorded before any tip was known waits for the grid point after
// the tip the committer first sees, like any other.
func TestUnstampedEntryWaits(t *testing.T) {
	f := newFake(140)
	p := ensure(t, testWallet(t, rootOne), t.TempDir(), f, nil)
	if err := p.Record(entry(t, "a.example")); err != nil {
		t.Fatal(err)
	}
	f.setTip(150)
	step(t, p)
	f.setTip(160)
	step(t, p)
	if len(f.commits) != 0 {
		t.Fatalf("committed at %d, before the next grid point", f.commits[0].height)
	}
	f.setTip(180)
	step(t, p)
	if len(f.commits) != 1 {
		t.Fatal("not committed at the grid point")
	}
}

// A torn tail is cut before the next append, and nothing after it is lost.
func TestTornTailThenAppend(t *testing.T) {
	f := newFake(100)
	w := testWallet(t, rootOne)
	dir := t.TempDir()
	p := ensure(t, w, dir, f, nil)
	step(t, p)
	if err := p.Record(entry(t, "a.example")); err != nil {
		t.Fatal(err)
	}
	fh, _ := os.OpenFile(filepath.Join(dir, "borg-queue-default.json"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = fh.WriteString(`{"entry":{"app":`)
	_ = fh.Close()
	q := ensure(t, w, dir, f, nil)
	for _, u := range []string{"b.example", "c.example"} {
		if err := q.Record(entry(t, u)); err != nil {
			t.Fatal(err)
		}
	}
	if es, err := q.Queued(); err != nil || len(es) != 3 {
		t.Fatalf("%d queued, %v", len(es), err)
	}
	// A bad line that is not the last is an error, not a silent loss.
	fh, _ = os.OpenFile(filepath.Join(dir, "borg-queue-default.json"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = fh.WriteString("not json\n")
	_ = fh.Close()
	if err := q.Record(entry(t, "d.example")); err == nil {
		t.Fatal("a corrupt queue read as good")
	}
}

// A paired Ensure without a chain or a host returns; the root key is read
// in Step, kept, and a change of it is told and not followed.
func TestPairedRootInStep(t *testing.T) {
	f := newFake(100)
	a := ensure(t, testWallet(t, rootOne), t.TempDir(), f, nil)
	step(t, a)
	hall, o, _ := a.Organization()
	dir := t.TempDir()
	if err := Pair(dir, "", Code(hall, o)); err != nil {
		t.Fatal(err)
	}
	other := testWallet(t, "4242424242424242424242424242424242424242424242424242424242424242")
	if _, err := Ensure(context.Background(), Options{Wallet: other, Originator: "x", Home: dir}); err != nil {
		t.Fatalf("paired Ensure without a chain: %v", err)
	}
	var notices []Notice
	d := ensure(t, other, dir, f, func(n Notice) { notices = append(notices, n) })
	step(t, d)
	first := hexKey(d.Device())
	// A recovery hands the chain to a new root.
	nk, _ := ec.NewPrivateKey()
	f.chains[o].root = hexKey(nk.PubKey())
	d2 := ensure(t, other, dir, f, func(n Notice) { notices = append(notices, n) })
	step(t, d2)
	if hexKey(d2.Device()) != first {
		t.Fatal("the member key followed a changed root")
	}
	found := false
	for _, n := range notices {
		found = found || n.Kind == "root-changed"
	}
	if !found {
		t.Fatalf("no root-changed notice: %v", notices)
	}
}

// Pair keeps a home's device key, and refuses a home that uses another
// organization.
func TestPairMerges(t *testing.T) {
	f := newFake(100)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "borg-principal-default.json"), []byte(`{"hall":"org_aaaaaaaaaa","device":"`+rootOne+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := ensure(t, testWallet(t, rootOne), t.TempDir(), f, nil)
	step(t, a)
	hall, o, _ := a.Organization()
	if err := Pair(dir, "", Code(hall, o)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "borg-principal-default.json"))
	if !strings.Contains(string(b), rootOne) {
		t.Fatalf("the device key was erased: %s", b)
	}
	var other Origin
	other[0] = 0x77
	if err := Pair(dir, "", Code(hall, other)); !errors.Is(err, ErrPaired) {
		t.Fatalf("paired over another organization: %v", err)
	}
}

func TestDedupe(t *testing.T) {
	e := func(app, unit string, added uint64) Entry { return Entry{App: app, Unit: unit, Added: added} }
	got := Dedupe([]Entry{e("bweb", "b", 1), e("bdns", "z", 1), e("bweb", "b", 2), e("bdns", "a", 1)})
	if len(got) != 3 || got[0].Unit != "a" || got[1].Unit != "z" || got[2].App != "bweb" || got[2].Added != 2 {
		t.Fatalf("%v", got)
	}
}

// The same unit recorded twice is committed once, the newer.
func TestCommitDedupes(t *testing.T) {
	f := newFake(100)
	p := ensure(t, testWallet(t, rootOne), t.TempDir(), f, nil)
	step(t, p)
	x := entry(t, "a.example")
	y := x
	y.Added = 9
	for _, e := range []Entry{x, y} {
		if err := p.Record(e); err != nil {
			t.Fatal(err)
		}
	}
	f.setTip(144)
	step(t, p)
	done, _ := p.Committed()
	if len(f.commits) != 1 || f.commits[0].n != 1 || len(done) != 1 || done[0].Added != 9 {
		t.Fatalf("commits %v committed %v", f.commits, done)
	}
}

// A device the root has not admitted is told once, and its queue is bounded.
func TestNotASigner(t *testing.T) {
	f := newFake(100)
	w := testWallet(t, rootOne)
	a := ensure(t, w, t.TempDir(), f, nil)
	step(t, a)
	hall, o, _ := a.Organization()
	dir := t.TempDir()
	if err := Pair(dir, "", Code(hall, o)); err != nil {
		t.Fatal(err)
	}
	var notices []Notice
	d := ensure(t, testWallet(t, "4242424242424242424242424242424242424242424242424242424242424242"), dir, f, func(n Notice) { notices = append(notices, n) })
	step(t, d)
	step(t, d)
	if len(notices) != 1 || notices[0].Kind != "not-a-signer" {
		t.Fatalf("notices %v", notices)
	}
	big := make([]queued, MaxQueue)
	for i := range big {
		big[i] = queued{Entry: entry(t, "a.example"), QueuedAt: 1}
	}
	if err := d.h.writeQueue(big); err != nil {
		t.Fatal(err)
	}
	if err := d.Record(entry(t, "b.example")); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("%v", err)
	}
}

// DeviceKey is the private half of Device: the stored key on the root's
// wallet, and a paired device's member key, which an Ensure after the first
// Step derives from the kept root with no chain, even when the home also
// holds a device key from before it was paired.
func TestDeviceKey(t *testing.T) {
	f := newFake(100)
	w := testWallet(t, rootOne)
	adir := t.TempDir()
	a := ensure(t, w, adir, f, nil)
	if a.DeviceKey() == nil || hexKey(a.DeviceKey().PubKey()) != hexKey(a.Device()) {
		t.Fatal("DeviceKey is not Device's private half")
	}
	step(t, a)
	a2, err := Ensure(context.Background(), Options{Wallet: w, Originator: "x", Home: adir})
	if err != nil || !a2.DeviceKey().PubKey().IsEqual(a.Device()) {
		t.Fatalf("the stored device key read back as another: %v", err)
	}

	hall, o, _ := a.Organization()
	dir := t.TempDir()
	// a device key kept from before the home was paired
	if err := os.WriteFile(filepath.Join(dir, "borg-principal-default.json"), []byte(`{"hall":"org_aaaaaaaaaa","device":"`+rootOne+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Pair(dir, "", Code(hall, o)); err != nil {
		t.Fatal(err)
	}
	other := testWallet(t, "4242424242424242424242424242424242424242424242424242424242424242")
	d := ensure(t, other, dir, f, nil)
	if d.DeviceKey() != nil || d.Device() != nil {
		t.Fatal("a member key before the root key was read")
	}
	step(t, d)
	ml, _ := contextkey.BorgMember(a.Root.Public)
	mk, _ := contextkey.Derive(context.Background(), other, "x", ml)
	if d.DeviceKey() == nil || hexKey(d.DeviceKey().PubKey()) != mk.Hex() {
		t.Fatal("a paired device's DeviceKey is not its member key")
	}
	// no chain: the member key comes from the kept root
	d2, err := Ensure(context.Background(), Options{Wallet: other, Originator: "x", Home: dir})
	if err != nil {
		t.Fatal(err)
	}
	if d2.DeviceKey() == nil || hexKey(d2.DeviceKey().PubKey()) != mk.Hex() || hexKey(d2.Device()) != mk.Hex() {
		t.Fatal("Ensure did not derive the member key from the kept root")
	}
}
