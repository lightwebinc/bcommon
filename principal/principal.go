package principal

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/contextkey"
)

// Options configure Ensure.
type Options struct {
	// Wallet is the principal's wallet. Every BRC-100 wallet is one.
	Wallet contextkey.Wallet
	// Originator is presented to the wallet on each call.
	Originator string
	// Name is the principal's name; DefaultName when empty.
	Name string
	// Home is the application home the state and the queue live in.
	Home string
	// Chain is borg's client. Without one, Ensure still derives the keys
	// and the hall, and Record still queues; nothing reaches a chain.
	Chain Chain
	// Notify receives notices: another chain under the key that this
	// package will not close by itself, and errors of the background run.
	Notify func(Notice)
	// Interval is the background run's period. Zero starts no background
	// run: the caller calls Step.
	Interval time.Duration
}

// Notice is something the person may need to act on.
type Notice struct {
	Kind   string // "other-chain", "error"
	Origin Origin
	Err    error
}

func (n Notice) String() string {
	if n.Err != nil {
		return fmt.Sprintf("principal: %s: %v", n.Kind, n.Err)
	}
	return fmt.Sprintf("principal: %s: %s", n.Kind, n.Origin)
}

// Principal is a wallet's organization of one.
type Principal struct {
	Name     string
	Hall     string
	Root     *contextkey.Key
	Recovery *ec.PublicKey

	o      Options
	h      *home
	device *ec.PrivateKey

	mu      sync.Mutex
	tip     uint32
	noticed map[Origin]bool
	// notSigner holds the origins "not-a-signer" was told for.
	notSigner map[Origin]bool
	stepping  sync.Mutex
	// stopped is closed when the background run ends.
	stopped chan struct{}
}

// ErrTooFewHosts is an Origins answer from fewer than MinHosts hosts.
var ErrTooFewHosts = errors.New("principal: too few hosts answered")

// ErrNoChain is a step without a Chain.
var ErrNoChain = errors.New("principal: no chain client")

// Ensure derives the principal's root key, its default recovery key and its
// hall, makes or reads the device key, and returns without waiting on a
// block or a host. With an Interval and a Chain it starts the background
// run, which ends with ctx.
func Ensure(ctx context.Context, o Options) (*Principal, error) {
	if o.Name == "" {
		o.Name = DefaultName
	}
	if err := CheckName(o.Name); err != nil {
		return nil, err
	}
	if o.Home == "" {
		return nil, errors.New("principal: no application home")
	}
	if err := os.MkdirAll(o.Home, 0o700); err != nil {
		return nil, err
	}
	rl, err := contextkey.BorgPrincipal(o.Name)
	if err != nil {
		return nil, err
	}
	root, err := contextkey.Derive(ctx, o.Wallet, o.Originator, rl)
	if err != nil {
		return nil, err
	}
	vl, err := contextkey.BorgRecovery(o.Name)
	if err != nil {
		return nil, err
	}
	rec, err := contextkey.Derive(ctx, o.Wallet, o.Originator, vl)
	if err != nil {
		return nil, err
	}
	hall, err := Hall(ctx, o.Wallet, o.Originator, o.Name)
	if err != nil {
		return nil, err
	}
	p := &Principal{Name: o.Name, Hall: hall, Root: root, Recovery: rec.Public, o: o,
		h: &home{dir: o.Home, name: o.Name}, noticed: map[Origin]bool{}, notSigner: map[Origin]bool{}}
	p.h.mu.Lock()
	s, err := p.h.load()
	if err == nil {
		err = p.initDevice(ctx, &s)
	}
	p.h.mu.Unlock()
	if err != nil {
		return nil, err
	}
	p.stopped = make(chan struct{})
	if o.Interval > 0 && o.Chain != nil {
		go p.run(ctx)
	} else {
		close(p.stopped)
	}
	return p, nil
}

// initDevice reads the stored device key, or, on a device with nothing
// stored, generates one: a device that shares the root's wallet holds a key
// the seed cannot make, so the root's wallet on another device cannot act
// as this one. A paired device with its own wallet uses its member key,
// derived from the organization's root key once a Step has read and kept
// it; a later Ensure derives it again from the kept root, through the
// wallet only.
func (p *Principal) initDevice(ctx context.Context, s *state) error {
	if s.Hall == "" {
		s.Hall = p.Hall
	}
	if err := p.h.repairQueue(); err != nil {
		return err
	}
	if s.Paired {
		// The member key needs the organization's root key, read through
		// a host: Step does that, so Ensure waits on no host. A root kept
		// by an earlier Step is read from the home.
		if s.Root != "" {
			k, err := p.memberKey(ctx, s.Root)
			if err != nil {
				return err
			}
			p.device = k
		}
		return p.h.save(*s)
	}
	k, ok, err := deviceKey(s)
	if err != nil {
		return err
	}
	if !ok {
		if k, err = ec.NewPrivateKey(); err != nil {
			return err
		}
		s.Device = hex.EncodeToString(k.Serialize())
	}
	p.device = k
	return p.h.save(*s)
}

// resolvePaired reads the paired organization's root key, keeps the first
// one read, and makes the member key from the kept one. A root that
// changes (a handover or a recovery) is told, never followed: the member
// key would change with it, and the root admitted the old one.
func (p *Principal) resolvePaired(ctx context.Context, s *state, o Origin) error {
	org, err := p.o.Chain.Root(ctx, s.Hall, o)
	if err != nil {
		return err
	}
	now := hexOf(org)
	if s.Root == "" {
		s.Root = now
		if err := p.saveRoot(now); err != nil {
			return err
		}
	} else if now != s.Root && !p.noticed[o] {
		p.noticed[o] = true
		p.notify(Notice{Kind: "root-changed", Origin: o})
	}
	if p.deviceKey() != nil {
		return nil
	}
	k, err := p.memberKey(ctx, s.Root)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.device = k
	p.mu.Unlock()
	return nil
}

// memberKey is this wallet's member key under the kept root key (hex).
func (p *Principal) memberKey(ctx context.Context, root string) (*ec.PrivateKey, error) {
	raw, err := hex.DecodeString(root)
	if err != nil {
		return nil, err
	}
	kept, err := ec.PublicKeyFromBytes(raw)
	if err != nil {
		return nil, err
	}
	l, err := contextkey.BorgMember(kept)
	if err != nil {
		return nil, err
	}
	k, err := contextkey.Derive(ctx, p.o.Wallet, p.o.Originator, l)
	if err != nil {
		return nil, err
	}
	return k.Private, nil
}

func hexOf(k *ec.PublicKey) string { return hex.EncodeToString(k.Compressed()) }

func (p *Principal) saveRoot(root string) error {
	p.h.mu.Lock()
	defer p.h.mu.Unlock()
	cur, err := p.h.load()
	if err != nil {
		return err
	}
	cur.Root = root
	return p.h.save(cur)
}

func (p *Principal) deviceKey() *ec.PrivateKey {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.device
}

// DeviceKey is the device key this principal signs the index with: the key
// kept in the application home for a device on the root's wallet, or a
// paired device's member key. It is a secret: the caller holds it as such
// and never logs or prints it. nil when Device is nil.
func (p *Principal) DeviceKey() *ec.PrivateKey { return p.deviceKey() }

// Device is the device key's public half: what the root admits. A paired
// device has none until a Step has read the organization's root key; an
// Ensure after that derives it from the root key the home kept.
func (p *Principal) Device() *ec.PublicKey {
	k := p.deviceKey()
	if k == nil {
		return nil
	}
	return k.PubKey()
}

// Organization is the organization this device uses, if it has one yet.
func (p *Principal) Organization() (hall string, origin Origin, ok bool) {
	p.h.mu.Lock()
	defer p.h.mu.Unlock()
	s, err := p.h.load()
	if err != nil || s.Origin == "" {
		return "", Origin{}, false
	}
	o, err := ParseOrigin(s.Origin)
	return s.Hall, o, err == nil
}

// Code is the text a person carries to pair another device: the hall and
// the origin.
func Code(hall string, origin Origin) string { return hall + " " + origin.String() }

// ParseCode reads Code's form.
func ParseCode(code string) (string, Origin, error) {
	f := strings.Fields(code)
	if len(f) != 2 {
		return "", Origin{}, errors.New("principal: a pairing code is a hall and an origin")
	}
	o, err := ParseOrigin(f[1])
	return f[0], o, err
}

// Pair stores an organization carried in by hand in a device's application
// home, for a device with its own wallet or a wallet that received the
// organization: its own derived hall is not the organization's. The device
// then shows its device key (Device) for the root to admit. Pair runs
// before Ensure; Ensure then derives the member key for the
// organization's root, which it reads through Chain.Root.
func Pair(homeDir, name, code string) error {
	if name == "" {
		name = DefaultName
	}
	if err := CheckName(name); err != nil {
		return err
	}
	hall, o, err := ParseCode(code)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return err
	}
	h := &home{dir: homeDir, name: name}
	h.mu.Lock()
	defer h.mu.Unlock()
	s, err := h.load()
	if err != nil {
		return err
	}
	if s.Origin != "" && s.Origin != o.String() {
		return fmt.Errorf("%w: this home already uses %s", ErrPaired, s.Origin)
	}
	if s.Origin != o.String() || !s.Paired {
		s.Root = ""
	}
	s.Hall, s.Origin, s.Paired = hall, o.String(), true
	return h.save(s)
}

// ErrPaired is Pair on a home that already uses another organization.
var ErrPaired = errors.New("principal: the home already uses an organization")

// MaxQueue bounds the local queue.
const MaxQueue = 4096

// ErrQueueFull is Record on a full queue: nothing has been committed for a
// long time, as when the device is not a signer.
var ErrQueueFull = errors.New("principal: the index queue is full")

// Record queues a unit for the sealed index and returns. Nothing on a chain
// is needed: the committer seals and commits the queue on the grid.
func (p *Principal) Record(e Entry) error {
	if err := e.Check(); err != nil {
		return err
	}
	if e.Added == 0 {
		e.Added = uint64(time.Now().Unix())
	}
	p.mu.Lock()
	tip := p.tip
	p.mu.Unlock()
	p.h.mu.Lock()
	defer p.h.mu.Unlock()
	qs, err := p.h.readQueue()
	if err != nil {
		return err
	}
	if len(qs) >= MaxQueue {
		return ErrQueueFull
	}
	return p.h.append(queued{Entry: e, QueuedAt: tip})
}

// Queued is the local queue.
func (p *Principal) Queued() ([]Entry, error) {
	p.h.mu.Lock()
	defer p.h.mu.Unlock()
	qs, err := p.h.readQueue()
	out := make([]Entry, 0, len(qs))
	for _, q := range qs {
		out = append(out, q.Entry)
	}
	return out, err
}

// Committed is this device's copy of what it committed.
func (p *Principal) Committed() ([]Entry, error) {
	p.h.mu.Lock()
	defer p.h.mu.Unlock()
	return p.h.committed()
}

func (p *Principal) notify(n Notice) {
	if p.o.Notify != nil {
		p.o.Notify(n)
	}
}

// Stopped is closed once the background run has ended (at once when none
// was started).
func (p *Principal) Stopped() <-chan struct{} { return p.stopped }

func (p *Principal) run(ctx context.Context) {
	defer close(p.stopped)
	t := time.NewTicker(p.o.Interval)
	defer t.Stop()
	for {
		if err := p.Step(ctx); err != nil && ctx.Err() == nil {
			p.notify(Notice{Kind: "error", Err: err})
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Step is one pass of the background run: find or mint the organization,
// close a first-use chain another holds more than, notice the others, and
// commit what the grid makes due.
func (p *Principal) Step(ctx context.Context) error {
	if p.o.Chain == nil {
		return ErrNoChain
	}
	p.stepping.Lock()
	defer p.stepping.Unlock()
	c := p.o.Chain
	tip, err := c.Height(ctx)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.tip = tip
	p.mu.Unlock()

	p.h.mu.Lock()
	s, err := p.h.load()
	p.h.mu.Unlock()
	if err != nil {
		return err
	}
	if s.Paired {
		o, err := ParseOrigin(s.Origin)
		if err != nil {
			return err
		}
		if err := p.resolvePaired(ctx, &s, o); err != nil {
			return err
		}
	} else if err := p.settle(ctx, &s); err != nil {
		return err
	}
	if s.Origin == "" {
		return nil
	}
	return p.commit(ctx, &s, tip)
}

// settle finds, joins, mints or moves, for a device that holds the root.
func (p *Principal) settle(ctx context.Context, s *state) error {
	c := p.o.Chain
	ans, err := c.Origins(ctx, p.Hall, p.Root.Public, p.Device())
	if err != nil {
		return err
	}
	if ans.Hosts < MinHosts {
		return ErrTooFewHosts
	}
	var mine *Candidate
	if s.Origin != "" {
		o, err := ParseOrigin(s.Origin)
		if err != nil {
			return err
		}
		for i := range ans.Candidates {
			if ans.Candidates[i].Origin == o {
				mine = &ans.Candidates[i]
			}
		}
		if mine != nil && mine.Closed {
			// Another device closed it: find again.
			s.Origin, mine = "", nil
		}
	}
	best, open := Best(ans.Candidates)
	switch {
	case s.Origin == "" && !open:
		o, err := c.Mint(ctx, Mint{Hall: p.Hall, Root: p.Root, Recovery: p.Recovery, Device: p.Device()})
		if err != nil {
			return err
		}
		s.Origin = o.String()
		return p.saveState(*s)
	case s.Origin == "":
		return p.join(ctx, s, best)
	}
	if mine == nil {
		// The hosts did not list the chain this device uses: they lag or
		// withhold. Nothing is decided on such an answer.
		return nil
	}
	for _, x := range Closable(ans.Candidates) {
		if x.Origin == mine.Origin {
			if err := p.join(ctx, s, best); err != nil {
				return err
			}
		}
		if err := c.Close(ctx, p.Hall, x.Origin, p.Root); err != nil {
			return err
		}
	}
	closable := map[Origin]bool{}
	for _, x := range Closable(ans.Candidates) {
		closable[x.Origin] = true
	}
	ours, _ := ParseOrigin(s.Origin)
	for _, x := range ans.Candidates {
		if x.Closed || x.Origin == ours || closable[x.Origin] || p.noticed[x.Origin] {
			continue
		}
		p.noticed[x.Origin] = true
		p.notify(Notice{Kind: "other-chain", Origin: x.Origin})
	}
	return nil
}

func (p *Principal) join(ctx context.Context, s *state, best Candidate) error {
	if !best.HasDevice {
		if err := p.o.Chain.Admit(ctx, p.Hall, best.Origin, p.Root, p.Device()); err != nil {
			return err
		}
	}
	s.Origin = best.Origin.String()
	return p.saveState(*s)
}

func (p *Principal) saveState(s state) error {
	p.h.mu.Lock()
	defer p.h.mu.Unlock()
	cur, err := p.h.load()
	if err != nil {
		return err
	}
	cur.Origin, cur.Hall = s.Origin, s.Hall
	return p.h.save(cur)
}

// commit seals and commits the entries the grid makes due.
func (p *Principal) commit(ctx context.Context, s *state, tip uint32) error {
	o, err := ParseOrigin(s.Origin)
	if err != nil {
		return err
	}
	pos, ok, err := p.o.Chain.Position(ctx, s.Hall, o, p.Device())
	if err != nil {
		return err
	}
	if !ok {
		// Until the root admits this device its queue cannot be committed.
		p.mu.Lock()
		told := p.notSigner[o]
		p.notSigner[o] = true
		p.mu.Unlock()
		if !told {
			p.notify(Notice{Kind: "not-a-signer", Origin: o})
		}
		return nil
	}
	p.h.mu.Lock()
	qs, err := p.h.readQueue()
	if err != nil {
		p.h.mu.Unlock()
		return err
	}
	// An entry queued before any tip was known is stamped now, so it waits
	// for the next grid point like any other.
	stamped := false
	for i := range qs {
		if qs[i].QueuedAt == 0 {
			qs[i].QueuedAt, stamped = tip, true
		}
	}
	if stamped {
		if err := p.h.writeQueue(qs); err != nil {
			p.h.mu.Unlock()
			return err
		}
	}
	p.h.mu.Unlock()
	var due, rest []queued
	for _, q := range qs {
		if Due(tip, pos, q.QueuedAt) {
			due = append(due, q)
		} else {
			rest = append(rest, q)
		}
	}
	if len(due) == 0 {
		return nil
	}
	es := make([]Entry, len(due))
	for i, q := range due {
		es[i] = q.Entry
	}
	es = Dedupe(es)
	if err := p.o.Chain.Commit(ctx, s.Hall, o, p.deviceKey(), es); err != nil {
		return err
	}
	p.h.mu.Lock()
	defer p.h.mu.Unlock()
	done, err := p.h.committed()
	if err != nil {
		return err
	}
	if err := writeJSON(p.h.path("index"), Dedupe(append(done, es...))); err != nil {
		return err
	}
	// Entries Recorded while Commit ran are kept.
	now, err := p.h.readQueue()
	if err != nil {
		return err
	}
	if len(now) > len(qs) {
		rest = append(rest, now[len(qs):]...)
	}
	return p.h.writeQueue(rest)
}

// Recommit commits this device's copy of the index again, after a resume or
// a recovery left the chain without it.
func (p *Principal) Recommit(ctx context.Context) error {
	if p.o.Chain == nil {
		return ErrNoChain
	}
	hall, o, ok := p.Organization()
	if !ok {
		return errors.New("principal: no organization yet")
	}
	es, err := p.Committed()
	if err != nil || len(es) == 0 {
		return err
	}
	return p.o.Chain.Commit(ctx, hall, o, p.deviceKey(), Dedupe(es))
}

// Dedupe keeps one entry per (app, unit), the latest in the slice, sorted
// by app then unit, bytewise: the order pages are packed in.
func Dedupe(es []Entry) []Entry {
	type k struct{ app, unit string }
	at := map[k]int{}
	var out []Entry
	for _, e := range es {
		key := k{e.App, e.Unit}
		if i, ok := at[key]; ok {
			out[i] = e
			continue
		}
		at[key] = len(out)
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].App != out[j].App {
			return out[i].App < out[j].App
		}
		return out[i].Unit < out[j].Unit
	})
	return out
}
