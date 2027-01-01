// Package walletsheet has a BRC-100 wallet pay for sheets of stamps (funding
// trees), one compartment at a time, with no moment at which a sheet is on
// its way to the chain and nothing but the wallet knows it.
//
// A sheet is held back. The wallet builds and signs it unsent, the Journal is
// given it whole, and only then is the wallet told to send it. A run that
// stops leaves either a signed action nobody sent, which Unsent finds under
// the compartment's labels, or a journal entry to send again. One that stops
// between the two calls a named sheet takes leaves an action that is not
// signed: no list gives the means to abort it, its coins stay reserved until
// the wallet drops it, and Unfinished counts it.
//
// A compartment is coin that is not to be tied on chain to other coin. The
// wallet chooses once, for the compartment's first coin (Fund), which goes
// into a basket of the compartment's own. Every sheet then names coins of
// that basket, and its change goes back to it. A wallet whose named coins
// fall short adds one of its general pool without a word, which
// ties the compartment to it. So a little more than the fee is left, and the
// transaction is read before the coins' signatures are made: one holding
// anything that was not asked for is aborted (ErrAdded). A transaction on
// coins the wallet chose comes signed, and is read before it is sent.
package walletsheet

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/util"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/purse"
)

// Label is on every action a Maker asks of a wallet.
const Label = "postage sheet"

const (
	// DefaultSlack is what a sheet leaves the miner above the fee expected.
	DefaultSlack = 20
	// DefaultMaxFee is the most a transaction pays the miner.
	DefaultMaxFee = 20_000

	// unlockLen is a P2PKH unlocking script: a signature of at most 72
	// bytes with its sighash byte, and a compressed key, each with its push.
	unlockLen = 108
	pageSize  = 100
	maxName   = 50
	maxLabels = 8
	// What a wallet shows, and lists, the two kinds of action as.
	coinAction  = "Coin for postage"
	sheetAction = "Sheet of postage"
	// reserved begins this package's own labels.
	reserved = "postage "
	// abortWait bounds an abort, which outlives the caller's context.
	abortWait = 20 * time.Second
	// pageWait bounds each page of a wallet's list. A compartment's history
	// has no bound, so the whole list is the caller's to bound.
	pageWait = 10 * time.Second
	// changeCost is the bytes of a P2PKH output and of the input that
	// spends it: what wallet-toolbox prices a change output of its own by.
	changeCost = 192
)

var (
	// ErrAdded is a wallet that put an input or an output into a
	// transaction beside what was asked. The action was aborted, unsent,
	// unless the error says the abort failed.
	ErrAdded = errors.New("walletsheet: the wallet added to the transaction")
	// ErrChanged is a wallet whose transaction does not hold what was asked.
	ErrChanged = errors.New("walletsheet: the wallet's transaction is not the one asked for")
	// ErrFee is a transaction that pays the miner more than MaxFee, or
	// whose fee cannot be worked out.
	ErrFee = errors.New("walletsheet: the wallet's transaction pays too high a fee")
	// ErrCoinShort is named coins too small for the sheet and its fee.
	ErrCoinShort = errors.New("walletsheet: the compartment's coins are too small for the sheet")
	// ErrName is a compartment name or label a wallet may refuse.
	ErrName = errors.New("walletsheet: bad compartment name or label")
	// ErrNotHeld is an abort of a transaction the wallet does not hold
	// unsent: it was aborted before, it was sent, or it never was.
	ErrNotHeld = errors.New("walletsheet: the wallet holds no such unsent transaction")
	// ErrOddCoin is an output in the compartment's basket that cannot be
	// spent from here.
	ErrOddCoin = errors.New("walletsheet: an output in the basket is not a coin of the compartment's")
)

// Compartment is one set of sheets kept apart from every other.
type Compartment struct {
	// Name is 1 to 50 lower-case letters and digits, with single spaces
	// between words. It names the wallet basket and a label, so it does not
	// change once the compartment holds coin.
	Name string
	// Labels are the operator's own, at most 8, in the same alphabet, and
	// none beginning "postage ", as this package's do. They are put on each
	// of the compartment's actions in the wallet.
	Labels []string
}

// Basket is the wallet basket of the compartment's coins.
func (c Compartment) Basket() string { return "postage coin " + c.Name }

// label tells the compartment's actions from every other's.
func (c Compartment) label() string { return "postage compartment " + c.Name }

func (c Compartment) labels() []string {
	return append([]string{Label, c.label()}, c.Labels...)
}

func (c Compartment) validate() error {
	if len(c.Labels) > maxLabels {
		return fmt.Errorf("%w: %d labels, at most %d", ErrName, len(c.Labels), maxLabels)
	}
	for _, s := range append([]string{c.Name}, c.Labels...) {
		if !plain(s) {
			return fmt.Errorf("%w: %q", ErrName, s)
		}
	}
	for _, s := range c.Labels {
		if strings.HasPrefix(s, reserved) {
			return fmt.Errorf("%w: %q begins as the compartments' own do", ErrName, s)
		}
	}
	return nil
}

func plain(s string) bool {
	if len(s) == 0 || len(s) > maxName || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	for i := range len(s) {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == ' ' && s[i-1] != ' ':
		default:
			return false
		}
	}
	return true
}

// EventKind is a step in the life of a transaction a wallet makes.
type EventKind string

// The steps, in order. Each is journaled before it is acted on. A transaction
// refused before it was journaled as signed is aborted with no event.
const (
	// EventSigned is a transaction the wallet signed and holds unsent. The
	// event carries it whole, and nothing is sent before it is journaled.
	EventSigned EventKind = "signed"
	// EventSending is the wallet about to be told to send it. A
	// transaction at this step may be on the chain.
	EventSending EventKind = "sending"
	// EventAborting is the wallet about to be told to drop it.
	EventAborting EventKind = "aborting"
)

// Event is one step, for an application's journal.
type Event struct {
	Kind        EventKind
	Compartment string
	Txid        chainhash.Hash
	// The rest is set for EventSigned. Count is the stamps of a sheet, or 0
	// for a compartment's coin; Sats is the value of each, or of the coin.
	Count int
	Sats  uint64
	Fee   uint64
	// Spends are the coins it spends.
	Spends []transaction.Outpoint
	// KeyID, when there is one, is the key of the compartment's coin that is
	// output Vout: the change of a sheet, or the coin itself.
	KeyID string
	Vout  uint32
	// BEEF is the transaction with its ancestry.
	BEEF []byte
}

// Coin is a coin of the compartment's: output Vout of Tx, which has its
// ancestry or its proof attached, locked to a key the wallet derives under
// Maker.Coins with KeyID.
type Coin struct {
	Tx    *transaction.Transaction
	Vout  uint32
	KeyID string
}

func (c *Coin) outpoint() transaction.Outpoint {
	return transaction.Outpoint{Txid: *c.Tx.TxID(), Index: c.Vout}
}

var errCoin = errors.New("walletsheet: a coin with no output or no key id")

func (c *Coin) whole() bool {
	return c.Tx != nil && uint64(c.Vout) < uint64(len(c.Tx.Outputs)) && c.Tx.Outputs[c.Vout] != nil && c.KeyID != ""
}

// Sats is the coin's value.
func (c *Coin) Sats() uint64 { return c.Tx.Outputs[c.Vout].Satoshis }

// Order is a sheet to make: Count stamps of Sats each, locked by Lock.
type Order struct {
	Lock  *script.Script
	Count int
	Sats  uint64
	// Coins, when there are any, are the compartment's coins that pay, and
	// the only ones that may (see Pick). With none the wallet chooses from
	// its general pool and keeps the change there: the sheet is then tied
	// to whatever else that pool pays for.
	Coins []Coin
}

// Held is a transaction the wallet signed and has not sent.
type Held struct {
	Tx *transaction.Transaction
	// BEEF is Tx with its ancestry.
	BEEF []byte
	Fee  uint64
	// Change is the coin left to the compartment. It is nil when the wallet
	// chose the coins, and when what was left was too little to keep.
	Change *Coin
}

// Txid is the transaction's id, which does not change when it is sent.
func (h *Held) Txid() chainhash.Hash { return *h.Tx.TxID() }

// Maker makes one compartment's sheets. It keeps no state of its own. Its
// methods may be called from any goroutine, but two sheets made at once from
// one coin are a double spend: the caller hands out a coin once.
type Maker struct {
	Wallet wallet.Interface
	// Originator is the name the calls are made under.
	Originator  string
	Compartment Compartment
	// Coins is the protocol the keys of the compartment's coins derive
	// under, for the wallet itself. It is the application's, and frozen
	// once a coin is locked under it.
	Coins wallet.Protocol
	// Fees is what the wallet charges, by its own setting: it sizes the
	// change of a named coin. Its rate (MaxRate applied) has to be the
	// wallet's. Below it the coin falls short and the wallet adds another;
	// above it the wallet finds enough over for a change output of its own.
	// Either is refused (ErrAdded), never paid, and refused again each time.
	// Floor is not used, as a wallet charges by size alone. Change under
	// Dust is left to the miner, as far as that stays under what the wallet
	// would take for change.
	Fees mint.Fees
	// Slack is left to the miner above that fee, so that a wallet that
	// counts a few bytes more has no reason to add a coin. 0 is
	// DefaultSlack, or less at a rate where a wallet would take that for
	// change. So much that it always would is refused.
	Slack uint64
	// MaxFee is the most a transaction pays the miner; 0 is DefaultMaxFee.
	MaxFee uint64
	// Journal is given each step before it is acted on, and required. Its
	// error stops the step: a signed transaction that cannot be journaled is
	// aborted. Calls come from whatever goroutines use the Maker.
	Journal func(Event) error
}

var yes, no = true, false

func (m *Maker) validate() error {
	switch {
	case m.Wallet == nil:
		return errors.New("walletsheet: no wallet")
	case m.Journal == nil:
		return errors.New("walletsheet: no journal")
	case m.Coins.Protocol == "":
		return errors.New("walletsheet: no protocol for the coins' keys")
	}
	return m.Compartment.validate()
}

func (m *Maker) maxFee() uint64 {
	if m.MaxFee > 0 {
		return m.MaxFee
	}
	return DefaultMaxFee
}

func (m *Maker) encryption(keyID string) wallet.EncryptionArgs {
	return wallet.EncryptionArgs{ProtocolID: m.Coins, KeyID: keyID, Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeSelf}}
}

// coinKey is the key of a coin, and the script that locks the coin to it.
func (m *Maker) coinKey(ctx context.Context, keyID string) ([]byte, *script.Script, error) {
	res, err := m.Wallet.GetPublicKey(ctx, wallet.GetPublicKeyArgs{EncryptionArgs: m.encryption(keyID)}, m.Originator)
	if err != nil {
		return nil, nil, fmt.Errorf("walletsheet: coin key: %w", err)
	}
	if res == nil || res.PublicKey == nil {
		return nil, nil, errors.New("walletsheet: the wallet answered no coin key")
	}
	addr, err := script.NewAddressFromPublicKey(res.PublicKey, true)
	if err != nil {
		return nil, nil, err
	}
	lock, err := p2pkh.Lock(addr)
	return res.PublicKey.Compressed(), lock, err
}

// newCoin is the output of a fresh coin of the compartment's. The key id is
// kept with it in the wallet, so the basket alone finds the coin again.
func (m *Maker) newCoin(ctx context.Context, sats uint64) (string, wallet.CreateActionOutput, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", wallet.CreateActionOutput{}, err
	}
	keyID := m.Compartment.Name + " " + hex.EncodeToString(b[:])
	_, lock, err := m.coinKey(ctx, keyID)
	if err != nil {
		return "", wallet.CreateActionOutput{}, err
	}
	return keyID, wallet.CreateActionOutput{LockingScript: *lock, Satoshis: sats, OutputDescription: "postage coin",
		Basket: m.Compartment.Basket(), CustomInstructions: keyID}, nil
}

// Fund has the wallet make a coin of sats for the compartment from its
// general pool: the one payment that leads back to it. The coin is held
// unsent and journaled; Send sends it.
func (m *Maker) Fund(ctx context.Context, sats uint64) (*Held, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	if sats == 0 {
		return nil, errors.New("walletsheet: a coin of nothing")
	}
	keyID, out, err := m.newCoin(ctx, sats)
	if err != nil {
		return nil, err
	}
	h, err := m.hold(ctx, coinAction, []wallet.CreateActionOutput{out}, nil, Event{Sats: sats, KeyID: keyID})
	if err != nil {
		return nil, err
	}
	return h, nil
}

// Hold has the wallet make the sheet o and hold it unsent: outputs 0 to
// Count-1 are its stamps. It is journaled before it is returned. Send sends
// it; Abort gives its coins back.
func (m *Maker) Hold(ctx context.Context, o Order) (*Held, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	if err := m.check(o.Lock, o.Count, o.Sats); err != nil {
		return nil, err
	}
	outs := make([]wallet.CreateActionOutput, 0, o.Count+1)
	for range o.Count {
		outs = append(outs, wallet.CreateActionOutput{LockingScript: *o.Lock, Satoshis: o.Sats, OutputDescription: "postage stamp"})
	}
	keyID := ""
	if len(o.Coins) > 0 {
		left, err := m.change(o)
		if err != nil {
			return nil, err
		}
		if left > 0 {
			id, out, err := m.newCoin(ctx, left)
			if err != nil {
				return nil, err
			}
			keyID, outs = id, append(outs, out)
		}
	}
	ev := Event{Count: o.Count, Sats: o.Sats, KeyID: keyID}
	if keyID != "" {
		ev.Vout = uint32(o.Count) //nolint:gosec // at most MaxFundingOutputs
	}
	return m.hold(ctx, sheetAction, outs, o.Coins, ev)
}

const maxSatoshis = 21_000_000 * 100_000_000

func (m *Maker) check(lock *script.Script, count int, sats uint64) error {
	switch {
	case lock == nil || len(*lock) == 0:
		return errors.New("walletsheet: no lock for the stamps")
	case count < 1 || count > mint.MaxFundingOutputs:
		return fmt.Errorf("walletsheet: %d stamps, want 1 to %d", count, mint.MaxFundingOutputs)
	case sats == 0 || sats > maxSatoshis/uint64(count):
		return fmt.Errorf("walletsheet: stamps of %d satoshis", sats)
	}
	return nil
}

// change is what the named coins leave the compartment after the stamps, the
// fee and the slack, or 0 when that is under the dust threshold.
func (m *Maker) change(o Order) (uint64, error) {
	var held uint64
	seen := map[transaction.Outpoint]bool{}
	for i := range o.Coins {
		c := &o.Coins[i]
		if !c.whole() {
			return 0, errCoin
		}
		if seen[c.outpoint()] {
			return 0, errors.New("walletsheet: a coin named twice")
		}
		seen[c.outpoint()] = true
		if held += c.Sats(); held > maxSatoshis {
			return 0, errors.New("walletsheet: the coins hold more than there is")
		}
	}
	fees := m.Fees
	fees.Floor = 0
	cost, err := fees.For(changeCost)
	if err != nil {
		return 0, err
	}
	slack := m.Slack
	if slack == 0 {
		slack = max(min(DefaultSlack, cost), 1)
	}
	// A wallet left with twice what a change output costs adds one.
	most := max(2*cost, slack+1)
	if m.Slack >= 2*cost && m.Slack > 1 {
		return 0, fmt.Errorf("walletsheet: a slack of %d satoshis: from %d on, a wallet at this rate makes it change", m.Slack, 2*cost)
	}
	const p2pkhOut = 8 + 1 + 25
	stamps := uint64(o.Count) * o.Sats
	count := func(n int) int { return len(util.VarInt(uint64(n)).Bytes()) } //nolint:gosec // a length
	size := 4 + count(len(o.Coins)) + len(o.Coins)*(36+1+unlockLen+4) + count(o.Count+1) + o.Count*(8+count(len(*o.Lock))+len(*o.Lock)) + 4
	need := func(size int) (uint64, error) {
		fee, err := fees.For(size)
		if err != nil {
			return 0, err
		}
		return stamps + fee + slack, nil
	}
	least, err := need(size)
	if err != nil {
		return 0, err
	}
	if held < least {
		return 0, fmt.Errorf("%w: they hold %d satoshis, and %d are needed", ErrCoinShort, held, least)
	}
	with, err := need(size + p2pkhOut)
	if err != nil {
		return 0, err
	}
	dust := m.Fees.Dust
	if dust == 0 {
		dust = m.Fees.Floor
	}
	dust = min(dust, most-slack)
	if held < with+max(dust, 1) {
		return 0, nil
	}
	return held - with, nil
}

// hold has the wallet make the transaction and keep it unsent, holds it to
// what was asked, and journals it as ev with the rest filled in.
func (m *Maker) hold(ctx context.Context, what string, outs []wallet.CreateActionOutput, coins []Coin, ev Event) (*Held, error) {
	args := wallet.CreateActionArgs{Description: what, Labels: m.Compartment.labels(), Outputs: outs,
		Options: &wallet.CreateActionOptions{NoSend: &yes, AcceptDelayedBroadcast: &no, RandomizeOutputs: &no}}
	var tx *transaction.Transaction
	var drop func(context.Context) error
	var err error
	if len(coins) == 0 {
		tx, drop, err = m.chosen(ctx, args)
	} else {
		tx, drop, err = m.named(ctx, args, coins)
	}
	// Nothing was sent, so every refusal gives the coins back.
	refuse := func(err error) (*Held, error) {
		if drop == nil {
			return nil, err
		}
		return nil, notDropped(err, drop(ctx))
	}
	if err != nil {
		return refuse(err)
	}
	if err := shape(tx, outs, coins); err != nil {
		return refuse(err)
	}
	fee, err := feeOf(tx)
	if err != nil {
		return refuse(err)
	}
	if fee > m.maxFee() {
		return refuse(fmt.Errorf("%w: %d satoshis, at most %d allowed", ErrFee, fee, m.maxFee()))
	}
	beef, err := tx.AtomicBEEF(false)
	if err != nil {
		return refuse(fmt.Errorf("%w: it came without its ancestry: %v", ErrChanged, err)) //nolint:errorlint // text
	}
	ev.Kind, ev.Compartment, ev.Txid, ev.Fee, ev.BEEF = EventSigned, m.Compartment.Name, *tx.TxID(), fee, beef
	for _, in := range tx.Inputs {
		ev.Spends = append(ev.Spends, transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex})
	}
	if err := m.Journal(ev); err != nil {
		return refuse(fmt.Errorf("walletsheet: journal: %w", err))
	}
	h := &Held{Tx: tx, BEEF: beef, Fee: fee}
	if ev.KeyID != "" {
		h.Change = &Coin{Tx: tx, Vout: ev.Vout, KeyID: ev.KeyID}
	}
	return h, nil
}

// notDropped is err with what the abort that followed it answered.
func notDropped(err, aerr error) error {
	switch {
	case aerr == nil:
		return err
	case errors.Is(aerr, ErrNotHeld):
		return fmt.Errorf("%w (and the wallet may have sent it: %w)", err, aerr)
	}
	return fmt.Errorf("%w (and the wallet still holds its coins: %w)", err, aerr)
}

// chosen has the wallet choose the coins, sign and keep the transaction in
// one call. In two, a wallet may answer one generation of ancestry, which
// nobody can spend from before it mines. It is checked signed: until it is
// sent an abort undoes it, by its txid.
func (m *Maker) chosen(ctx context.Context, args wallet.CreateActionArgs) (*transaction.Transaction, func(context.Context) error, error) {
	res, err := m.Wallet.CreateAction(ctx, args, m.Originator)
	if err != nil {
		return nil, nil, fmt.Errorf("walletsheet: %w", err)
	}
	if res == nil {
		return nil, nil, fmt.Errorf("%w: the wallet answered nothing", ErrChanged)
	}
	if st := res.SignableTransaction; st != nil && len(st.Reference) > 0 {
		return nil, m.dropRef(st.Reference), fmt.Errorf("%w: the wallet asks for signatures, and nothing here is the caller's to sign", ErrChanged)
	}
	var drop func(context.Context) error
	if res.Txid != (chainhash.Hash{}) {
		drop = func(ctx context.Context) error { return m.abortTxid(ctx, res.Txid) }
	}
	tx, err := parse(res.Tx)
	if err != nil {
		return nil, drop, err
	}
	if drop == nil {
		id := *tx.TxID()
		drop = func(ctx context.Context) error { return m.abortTxid(ctx, id) }
	}
	return tx, drop, signedAs(tx, res.Txid)
}

// signed reports whether each input has a script, or a block has tx.
func signed(tx *transaction.Transaction) bool {
	return tx.MerklePath != nil || !slices.ContainsFunc(tx.Inputs, func(in *transaction.TransactionInput) bool {
		return in.UnlockingScript == nil || len(*in.UnlockingScript) == 0
	})
}

// signedAs holds a transaction the wallet calls signed to having a script for
// each input, and to the id the wallet knows it by: what is recorded and sent
// is that id.
func signedAs(tx *transaction.Transaction, id chainhash.Hash) error {
	if !signed(tx) {
		return fmt.Errorf("%w: it is not signed", ErrChanged)
	}
	if id != (chainhash.Hash{}) && id != *tx.TxID() {
		return fmt.Errorf("%w: the wallet calls it %s, and it is %s", ErrChanged, id, tx.TxID())
	}
	return nil
}

func (m *Maker) dropRef(ref []byte) func(context.Context) error {
	return func(ctx context.Context) error { return m.abort(ctx, ref) }
}

// named has the wallet build the transaction on coins, reads it before
// anything is signed, and signs for them. The answer is the wallet's
// transaction on the caller's own copies of the coins, with their whole
// ancestry.
func (m *Maker) named(ctx context.Context, args wallet.CreateActionArgs, coins []Coin) (*transaction.Transaction, func(context.Context) error, error) {
	beef := transaction.NewBeefV2()
	for i := range coins {
		b, err := coins[i].Tx.BEEF()
		if err == nil {
			err = beef.MergeBeefBytes(b)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("walletsheet: the coin's ancestry: %w", err)
		}
		args.Inputs = append(args.Inputs, wallet.CreateActionInput{Outpoint: coins[i].outpoint(),
			UnlockingScriptLength: unlockLen, InputDescription: "postage coin"})
	}
	var err error
	if args.InputBEEF, err = beef.Bytes(); err != nil {
		return nil, nil, fmt.Errorf("walletsheet: the coins' ancestry: %w", err)
	}
	res, err := m.Wallet.CreateAction(ctx, args, m.Originator)
	if err != nil {
		return nil, nil, fmt.Errorf("walletsheet: %w", err)
	}
	if res == nil || res.SignableTransaction == nil || len(res.SignableTransaction.Reference) == 0 {
		return nil, nil, fmt.Errorf("%w: the wallet answered nothing to sign", ErrChanged)
	}
	ref := res.SignableTransaction.Reference
	drop := m.dropRef(ref)
	draft, err := parse(res.SignableTransaction.Tx)
	if err != nil {
		return nil, drop, err
	}
	if err := shape(draft, args.Outputs, coins); err != nil {
		return nil, drop, err
	}
	spends, err := m.unlock(ctx, draft, coins)
	if err != nil {
		return nil, drop, err
	}
	signed, err := m.Wallet.SignAction(ctx, wallet.SignActionArgs{Reference: ref,
		Spends:  spends,
		Options: &wallet.SignActionOptions{NoSend: &yes, AcceptDelayedBroadcast: &no}}, m.Originator)
	if err != nil {
		return nil, drop, fmt.Errorf("walletsheet: %w", err)
	}
	if signed == nil {
		return nil, drop, fmt.Errorf("%w: the wallet answered nothing signed", ErrChanged)
	}
	tx, err := parse(signed.Tx)
	if err != nil {
		return nil, drop, err
	}
	if err := shape(tx, args.Outputs, coins); err != nil {
		return nil, drop, err
	}
	if err := signedAs(tx, signed.Txid); err != nil {
		return nil, drop, err
	}
	for i, in := range tx.Inputs {
		if !bytes.Equal(*in.UnlockingScript, spends[uint32(i)].UnlockingScript) { //nolint:gosec // a transaction's inputs
			return nil, drop, fmt.Errorf("%w: input %d does not carry the signature made for it", ErrChanged, i)
		}
	}
	attach(tx, coins)
	return tx, drop, nil
}

func parse(b []byte) (*transaction.Transaction, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: the wallet answered no transaction", ErrChanged)
	}
	_, tx, _, err := guard.ParseBEEF(b, guard.DefaultBound)
	if err != nil || tx == nil {
		return nil, fmt.Errorf("%w: it does not parse: %v", ErrChanged, err) //nolint:errorlint // text
	}
	return tx, nil
}

// shape holds the wallet's transaction to what was asked: the outputs asked
// for, first and in order; and with named coins those alone and nothing
// more. Where the wallet chose, its change may follow, and as only it can
// tell its own change, each output past those asked must look like change.
func shape(tx *transaction.Transaction, outs []wallet.CreateActionOutput, coins []Coin) error {
	if tx.LockTime != 0 || len(tx.Inputs) == 0 {
		return fmt.Errorf("%w: lock time %d, %d inputs", ErrChanged, tx.LockTime, len(tx.Inputs))
	}
	if len(tx.Outputs) < len(outs) {
		return fmt.Errorf("%w: %d outputs of %d", ErrChanged, len(tx.Outputs), len(outs))
	}
	for i, o := range outs {
		got := tx.Outputs[i]
		if got.Satoshis != o.Satoshis || got.LockingScript == nil || !bytes.Equal(*got.LockingScript, o.LockingScript) {
			return fmt.Errorf("%w: output %d", ErrChanged, i)
		}
	}
	if len(coins) == 0 {
		for i, o := range tx.Outputs[len(outs):] {
			if o.LockingScript == nil || !o.LockingScript.IsP2PKH() {
				return fmt.Errorf("%w: output %d is not asked for and not change", ErrAdded, len(outs)+i)
			}
		}
		return nil
	}
	if len(tx.Inputs) != len(coins) || len(tx.Outputs) != len(outs) {
		return fmt.Errorf("%w: %d inputs and %d outputs, asked for %d and %d", ErrAdded, len(tx.Inputs), len(tx.Outputs), len(coins), len(outs))
	}
	// The coins are distinct, so as many inputs each spending one of them
	// and none twice are all of them, in whatever order.
	spent := map[transaction.Outpoint]bool{}
	for i, in := range tx.Inputs {
		c := spentBy(in, coins)
		if c == nil || spent[c.outpoint()] {
			return fmt.Errorf("%w: input %d does not spend a named coin", ErrChanged, i)
		}
		spent[c.outpoint()] = true
	}
	return nil
}

func spentBy(in *transaction.TransactionInput, coins []Coin) *Coin {
	for i := range coins {
		if in.SourceTXID != nil && *in.SourceTXID == *coins[i].Tx.TxID() && in.SourceTxOutIndex == coins[i].Vout {
			return &coins[i]
		}
	}
	return nil
}

// attach gives each input the caller's own copy of its coin.
func attach(tx *transaction.Transaction, coins []Coin) {
	for _, in := range tx.Inputs {
		in.SourceTransaction = spentBy(in, coins).Tx
	}
}

// feeOf is what tx pays the miner, from the sources in its BEEF.
func feeOf(tx *transaction.Transaction) (uint64, error) {
	var in, out uint64
	for i, txin := range tx.Inputs {
		src := txin.SourceTxOutput()
		if src == nil {
			return 0, fmt.Errorf("%w: input %d's value is not in the BEEF", ErrFee, i)
		}
		in += src.Satoshis
	}
	for _, o := range tx.Outputs {
		out += o.Satoshis
	}
	if in < out {
		return 0, fmt.Errorf("%w: the outputs hold more than the inputs", ErrFee)
	}
	return in - out, nil
}

// keyOf is the key a coin is locked to, or ErrOddCoin when it is not one the
// wallet derives under the coin's key id.
func (m *Maker) keyOf(ctx context.Context, c *Coin) ([]byte, error) {
	pub, lock, err := m.coinKey(ctx, c.KeyID)
	if err != nil {
		return nil, err
	}
	if src := c.Tx.Outputs[c.Vout]; src.LockingScript == nil || !src.LockingScript.Equals(lock) {
		return nil, fmt.Errorf("%w: %s.%d is not locked to the wallet's key %q", ErrOddCoin, c.Tx.TxID(), c.Vout, c.KeyID)
	}
	return pub, nil
}

// unlock signs for the named coins, which are all of tx's inputs. What a
// signature commits to the value of is the caller's own copy of a coin, not
// the wallet's word.
func (m *Maker) unlock(ctx context.Context, tx *transaction.Transaction, coins []Coin) (map[uint32]wallet.SignActionSpend, error) {
	attach(tx, coins)
	spends := make(map[uint32]wallet.SignActionSpend, len(tx.Inputs))
	for i := range uint32(len(tx.Inputs)) { //nolint:gosec // a transaction's inputs
		coin := spentBy(tx.Inputs[i], coins)
		pub, err := m.keyOf(ctx, coin)
		if err != nil {
			return nil, err
		}
		digest, err := tx.CalcInputSignatureHash(i, sighash.AllForkID)
		if err != nil {
			return nil, err
		}
		res, err := m.Wallet.CreateSignature(ctx, wallet.CreateSignatureArgs{EncryptionArgs: m.encryption(coin.KeyID), HashToDirectlySign: digest}, m.Originator)
		if err != nil {
			return nil, fmt.Errorf("walletsheet: sign for the coin: %w", err)
		}
		if res == nil || res.Signature == nil {
			return nil, errors.New("walletsheet: the wallet answered no signature for the coin")
		}
		u := &script.Script{}
		if err := u.AppendPushData(append(res.Signature.Serialize(), byte(sighash.AllForkID))); err != nil {
			return nil, err
		}
		if err := u.AppendPushData(pub); err != nil {
			return nil, err
		}
		spends[i] = wallet.SignActionSpend{UnlockingScript: *u}
	}
	return spends, nil
}

// Send journals that txid is being sent and has the wallet send it. It may
// be called again for one sent before, as a start does for each it finds
// journaled and not seen mined. The wallet's yes is not proof that the
// network took it: only a block is.
func (m *Maker) Send(ctx context.Context, txid chainhash.Hash) error {
	if err := m.validate(); err != nil {
		return err
	}
	if err := m.Journal(Event{Kind: EventSending, Compartment: m.Compartment.Name, Txid: txid}); err != nil {
		return fmt.Errorf("walletsheet: journal: %w", err)
	}
	_, err := purse.Send(ctx, m.Wallet, m.Originator, txid)
	return err
}

// Abort has the wallet drop a transaction it holds unsent, and its coins are
// free again. It names the action by txid, as a start that has only the
// wallet's list can. Never abort one that was journaled as sending. One the
// wallet does not hold unsent is ErrNotHeld, as after an abort whose answer
// was lost.
func (m *Maker) Abort(ctx context.Context, txid chainhash.Hash) error {
	if err := m.validate(); err != nil {
		return err
	}
	if err := m.Journal(Event{Kind: EventAborting, Compartment: m.Compartment.Name, Txid: txid}); err != nil {
		return fmt.Errorf("walletsheet: journal: %w", err)
	}
	return m.abortTxid(ctx, txid)
}

// abortTxid aborts an action by its txid. A reference is bytes here and
// base64 text to a wallet over JSON. A TypeScript wallet-toolbox looks for a
// txid in that text, so it is given the bytes whose base64 reads as the
// txid's 64 digits; a Go wallet looks for the digits in the bytes. Neither
// form names another action. When both fail the wallet's list says whether
// anything is still held.
func (m *Maker) abortTxid(ctx context.Context, txid chainhash.Hash) error {
	text, err := base64.StdEncoding.DecodeString(txid.String())
	if err != nil {
		return err // 64 hex digits are base64
	}
	first := m.abort(ctx, text)
	if first == nil {
		return nil
	}
	second := m.abort(ctx, []byte(txid.String()))
	if second == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	st, err := m.status(ctx, txid)
	if err == nil && (st == "" || st == statusFailed || sent(st)) {
		return fmt.Errorf("%w: %s", ErrNotHeld, txid)
	}
	return errors.Join(first, second, err)
}

func (m *Maker) abort(ctx context.Context, ref []byte) error {
	// A caller that gave up still wants its coins back.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abortWait)
	defer cancel()
	res, err := m.Wallet.AbortAction(ctx, wallet.AbortActionArgs{Reference: ref}, m.Originator)
	if err != nil {
		return fmt.Errorf("walletsheet: abort: %w", err)
	}
	if res == nil || !res.Aborted {
		return errors.New("walletsheet: the wallet did not abort")
	}
	return nil
}

// Unsent is every transaction of the compartment's the wallet signed and
// holds unsent. A start aborts those its journal does not know, and sends
// those it journaled and wants, before it makes another sheet.
func (m *Maker) Unsent(ctx context.Context) ([]chainhash.Hash, error) {
	return m.unsent(ctx, "")
}

// UnsentSheets is Unsent without the coins Fund made, which whoever called
// Fund may be about to send.
func (m *Maker) UnsentSheets(ctx context.Context) ([]chainhash.Hash, error) {
	return m.unsent(ctx, sheetAction)
}

// unsent lists the actions held unsent of one description, or of any.
func (m *Maker) unsent(ctx context.Context, what string) ([]chainhash.Hash, error) {
	var ids []chainhash.Hash
	err := m.actions(ctx, func(a wallet.Action) {
		if what != "" && a.Description != what {
			return
		}
		if a.Status == wallet.ActionStatusNoSend && !slices.Contains(ids, a.Txid) {
			ids = append(ids, a.Txid)
		}
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// Unfinished counts the compartment's actions the wallet built and nobody
// signed, which a run stopped between the two leaves. Their coins are not in
// CoinsHeld until the wallet drops the action, as it does in its own time:
// funding the compartment again meanwhile only adds a tie. A wallet may leave
// them off its list.
func (m *Maker) Unfinished(ctx context.Context) (int, error) {
	n := 0
	err := m.actions(ctx, func(a wallet.Action) {
		if a.Status == wallet.ActionStatusUnsigned {
			n++
		}
	})
	return n, err
}

// status is what the wallet's list says of a transaction, or "" when it is
// not on it: a wallet leaves off what was aborted and what failed.
func (m *Maker) status(ctx context.Context, txid chainhash.Hash) (wallet.ActionStatus, error) {
	var st wallet.ActionStatus
	err := m.actions(ctx, func(a wallet.Action) {
		if a.Txid == txid {
			st = a.Status
		}
	})
	return st, err
}

const statusFailed = wallet.ActionStatus(wallet.ActionResultStatusFailed)

// sent reports whether a wallet that gives an action this status has sent it
// or is about to.
func sent(st wallet.ActionStatus) bool {
	return st == wallet.ActionStatusUnproven || st == wallet.ActionStatusSending || st == wallet.ActionStatusCompleted
}

// actions gives each of the compartment's actions to f.
func (m *Maker) actions(ctx context.Context, f func(wallet.Action)) error {
	if err := m.validate(); err != nil {
		return err
	}
	// A wallet answers ten, oldest first, unless asked for more, so the
	// newest, which a stopped run left, are on the last page.
	for read := uint32(0); ; {
		limit, offset := uint32(pageSize), read
		pctx, cancel := context.WithTimeout(ctx, pageWait)
		res, err := m.Wallet.ListActions(pctx, wallet.ListActionsArgs{Labels: []string{Label, m.Compartment.label()},
			LabelQueryMode: wallet.QueryModeAll, Limit: &limit, Offset: &offset}, m.Originator)
		cancel()
		if err != nil {
			return fmt.Errorf("walletsheet: list: %w", err)
		}
		if res == nil {
			return errors.New("walletsheet: the wallet answered no list")
		}
		for _, a := range res.Actions {
			f(a)
		}
		read += uint32(len(res.Actions)) //nolint:gosec // a page
		if len(res.Actions) == 0 || read >= res.TotalActions {
			return nil
		}
	}
}

// CoinsHeld is the compartment's coins as the wallet's basket has them: what
// finds them again when the journal is gone. The change of a sheet held unsent
// is among them, and is gone if that sheet is aborted; to spend it is to send
// that sheet too. Outputs that cannot be spent from here are told of in an
// error wrapping ErrOddCoin, beside the coins that can.
func (m *Maker) CoinsHeld(ctx context.Context) ([]Coin, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	var coins []Coin
	var odd []error
	for read := uint32(0); ; {
		limit, offset := uint32(pageSize), read
		res, err := m.Wallet.ListOutputs(ctx, wallet.ListOutputsArgs{Basket: m.Compartment.Basket(), Include: wallet.OutputIncludeEntireTransactions,
			IncludeCustomInstructions: &yes, Limit: &limit, Offset: &offset}, m.Originator)
		if err != nil {
			return nil, fmt.Errorf("walletsheet: list: %w", err)
		}
		if res == nil {
			return nil, errors.New("walletsheet: the wallet answered no list")
		}
		// While a sheet is being made, a wallet may list its change with no
		// txid, as spendable, and with no transaction to it.
		outs := slices.DeleteFunc(slices.Clone(res.Outputs), func(o wallet.Output) bool {
			if o.Spendable && o.Outpoint.Txid == (chainhash.Hash{}) {
				odd = append(odd, fmt.Errorf("%w: %d satoshis are of a transaction nobody signed yet", ErrOddCoin, o.Satoshis))
				return true
			}
			return !o.Spendable
		})
		if len(outs) > 0 {
			beef, _, _, err := guard.ParseBEEF(res.BEEF, guard.DefaultBound)
			if err != nil {
				return nil, fmt.Errorf("walletsheet: the coins' transactions: %w", err)
			}
			for _, o := range outs {
				tx := beef.FindAtomicTransaction(o.Outpoint.Txid.String())
				if tx == nil || uint64(o.Outpoint.Index) >= uint64(len(tx.Outputs)) || o.CustomInstructions == "" {
					odd = append(odd, fmt.Errorf("%w: %s.%d came without its transaction or its key id", ErrOddCoin, o.Outpoint.Txid, o.Outpoint.Index))
					continue
				}
				if !signed(tx) {
					odd = append(odd, fmt.Errorf("%w: %s.%d is of a transaction nobody signed", ErrOddCoin, o.Outpoint.Txid, o.Outpoint.Index))
					continue
				}
				coins = append(coins, Coin{Tx: tx, Vout: o.Outpoint.Index, KeyID: o.CustomInstructions})
			}
		}
		read += uint32(len(res.Outputs)) //nolint:gosec // a page
		if len(res.Outputs) == 0 || read >= res.TotalOutputs {
			return coins, errors.Join(odd...)
		}
	}
}

// Pick chooses from coins those that pay for count stamps of sats each under
// lock: the fewest, largest first. Coin that came back from a sheet is a
// little less than the sheet cost, so in time one coin is not enough.
// ErrCoinShort means all of them together are not.
func (m *Maker) Pick(coins []Coin, lock *script.Script, count int, sats uint64) ([]Coin, error) {
	if err := m.check(lock, count, sats); err != nil {
		return nil, err
	}
	for i := range coins {
		if !coins[i].whole() {
			return nil, errCoin
		}
	}
	sorted := slices.Clone(coins)
	slices.SortStableFunc(sorted, func(a, b Coin) int { return cmp.Compare(b.Sats(), a.Sats()) })
	err := fmt.Errorf("%w: it has none", ErrCoinShort)
	for n := 1; n <= len(sorted); n++ {
		if _, err = m.change(Order{Lock: lock, Count: count, Sats: sats, Coins: sorted[:n]}); err == nil {
			return sorted[:n], nil
		}
		if !errors.Is(err, ErrCoinShort) {
			return nil, err
		}
	}
	return nil, err
}

// BackScript is a lock for coin that is to come back to the compartment from
// a transaction the wallet does not make (a reclaim of stamps), under
// keyID. Take gives the wallet such a coin once the transaction has mined.
// Neither is journaled, and until Take the wallet knows nothing of the coin:
// the application saves the transaction and keyID before it sends it.
func (m *Maker) BackScript(ctx context.Context, keyID string) (*script.Script, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	_, lock, err := m.coinKey(ctx, keyID)
	return lock, err
}

// Take puts output vout of tx, locked by BackScript under keyID, into the
// compartment's basket. tx carries its proof or its ancestry. Never take a
// coin twice: a wallet may refuse it, or may offer it again though a sheet
// has spent it since. Ask Took first when a Take may have gone through.
func (m *Maker) Take(ctx context.Context, tx *transaction.Transaction, vout uint32, keyID string) error {
	lock, err := m.BackScript(ctx, keyID)
	if err != nil {
		return err
	}
	if tx == nil || uint64(vout) >= uint64(len(tx.Outputs)) || tx.Outputs[vout].LockingScript == nil || !tx.Outputs[vout].LockingScript.Equals(lock) {
		return fmt.Errorf("walletsheet: output %d is not locked to the key %q", vout, keyID)
	}
	beef, err := tx.AtomicBEEF(false)
	if err != nil {
		return fmt.Errorf("walletsheet: take: %w", err)
	}
	res, err := m.Wallet.InternalizeAction(ctx, wallet.InternalizeActionArgs{Tx: beef, Description: "Postage coin back", Labels: m.Compartment.labels(),
		Outputs: []wallet.InternalizeOutput{{OutputIndex: vout, Protocol: wallet.InternalizeProtocolBasketInsertion,
			InsertionRemittance: &wallet.BasketInsertion{Basket: m.Compartment.Basket(), CustomInstructions: keyID}}}}, m.Originator)
	if err != nil {
		return fmt.Errorf("walletsheet: take: %w", err)
	}
	if res == nil || !res.Accepted {
		return errors.New("walletsheet: the wallet did not take the coin")
	}
	return nil
}

// Took reports whether the wallet has txid among the compartment's
// transactions, as it has once a coin of it was taken, spent since or not. It
// reads the compartment's whole history, which can be long.
func (m *Maker) Took(ctx context.Context, txid chainhash.Hash) (bool, error) {
	st, err := m.status(ctx, txid)
	return err == nil && st != "" && st != statusFailed, err
}
