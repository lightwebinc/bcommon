// Package walletsheet has a BRC-100 wallet pay for sheets of stamps (funding
// trees), one compartment at a time, with no moment at which a sheet is on
// its way to the chain and nothing but the wallet knows it.
//
// A sheet is held back. The wallet builds and signs it unsent, the Journal is
// given it whole, and only then is the wallet told to send it. A run that
// stops leaves either a signed action nobody sent, which Unsent finds under
// the compartment's labels, or a journal entry to send again.
//
// A compartment is coin that is not to be tied on chain to other coin. The
// wallet chooses once, for the compartment's first coin (Fund), which goes
// into a basket of the compartment's own. Every sheet then names coins of
// that basket, and its change goes back to it. A wallet whose named coins
// fall short adds one of its general pool without a word, which
// ties the compartment to it. So a little more than the fee is left, and the
// transaction is read before it is signed: one holding anything that was not
// asked for is aborted (ErrAdded).
package walletsheet

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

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
)

// Compartment is one set of sheets kept apart from every other.
type Compartment struct {
	// Name is 1 to 50 lower-case letters and digits, with single spaces
	// between words. It names the wallet basket and a label, so it does not
	// change once the compartment holds coin.
	Name string
	// Labels are the operator's own, at most 8, in the same alphabet. They
	// are put on each of the compartment's actions in the wallet.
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

// The steps, in order. Each is journaled before it is acted on.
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
	// Fees is what the wallet is expected to charge, by its own setting:
	// it sizes the change of a named coin. Change under its dust threshold
	// is left to the miner. A rate below the wallet's makes the coin fall
	// short, which is refused (ErrAdded), never paid.
	Fees mint.Fees
	// Slack is left to the miner above that fee, so that a wallet that
	// counts a few bytes more has no reason to add a coin. 0 is
	// DefaultSlack.
	Slack uint64
	// MaxFee is the most a transaction pays the miner; 0 is DefaultMaxFee.
	MaxFee uint64
	// Journal is given each step before it is acted on, and required. Its
	// error stops the step: a signed transaction that cannot be journaled is
	// aborted.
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
	h, err := m.hold(ctx, "Coin for postage", []wallet.CreateActionOutput{out}, nil, 0, sats)
	if err != nil {
		return nil, err
	}
	h.Change = &Coin{Tx: h.Tx, Vout: 0, KeyID: keyID}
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
	h, err := m.hold(ctx, "Sheet of postage", outs, o.Coins, o.Count, o.Sats)
	if err != nil {
		return nil, err
	}
	if keyID != "" {
		h.Change = &Coin{Tx: h.Tx, Vout: uint32(o.Count), KeyID: keyID} //nolint:gosec // at most MaxFundingOutputs
	}
	return h, nil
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
		if c.Tx == nil || uint64(c.Vout) >= uint64(len(c.Tx.Outputs)) || c.KeyID == "" {
			return 0, errors.New("walletsheet: a coin with no output or no key id")
		}
		if seen[c.outpoint()] {
			return 0, errors.New("walletsheet: a coin named twice")
		}
		seen[c.outpoint()] = true
		if held += c.Sats(); held > maxSatoshis {
			return 0, errors.New("walletsheet: the coins hold more than there is")
		}
	}
	slack := m.Slack
	if slack == 0 {
		slack = DefaultSlack
	}
	const p2pkhOut = 8 + 1 + 25
	stamps := uint64(o.Count) * o.Sats
	count := func(n int) int { return len(util.VarInt(uint64(n)).Bytes()) } //nolint:gosec // a length
	size := 4 + count(len(o.Coins)) + len(o.Coins)*(36+1+unlockLen+4) + count(o.Count+1) + o.Count*(8+count(len(*o.Lock))+len(*o.Lock)) + 4
	need := func(size int) (uint64, error) {
		fee, err := m.Fees.For(size)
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
	if held < with+max(dust, 1) {
		return 0, nil
	}
	return held - with, nil
}

// hold has the wallet make the transaction and keep it unsent, holds it to
// what was asked, and journals it.
func (m *Maker) hold(ctx context.Context, what string, outs []wallet.CreateActionOutput, coins []Coin, count int, sats uint64) (*Held, error) {
	args := wallet.CreateActionArgs{Description: what, Labels: m.Compartment.labels(), Outputs: outs,
		Options: &wallet.CreateActionOptions{NoSend: &yes, AcceptDelayedBroadcast: &no, RandomizeOutputs: &no}}
	var tx *transaction.Transaction
	var ref []byte
	var err error
	if len(coins) == 0 {
		tx, ref, err = m.chosen(ctx, args)
	} else {
		tx, ref, err = m.named(ctx, args, coins)
	}
	// Nothing was sent, so every refusal gives the coins back.
	refuse := func(err error) (*Held, error) {
		if len(ref) == 0 {
			return nil, err
		}
		if aerr := m.abort(ctx, ref); aerr != nil {
			return nil, fmt.Errorf("%w (and the wallet still holds its coins: %w)", err, aerr)
		}
		return nil, err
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
	ev := Event{Kind: EventSigned, Compartment: m.Compartment.Name, Txid: *tx.TxID(), Count: count, Sats: sats, Fee: fee, BEEF: beef}
	for _, in := range tx.Inputs {
		ev.Spends = append(ev.Spends, transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex})
	}
	if err := m.Journal(ev); err != nil {
		return refuse(fmt.Errorf("walletsheet: journal: %w", err))
	}
	return &Held{Tx: tx, BEEF: beef, Fee: fee}, nil
}

// chosen has the wallet choose the coins, sign and keep the transaction in
// one call. In two, a wallet may answer one generation of ancestry, which
// nobody can spend from before it mines. It is checked signed: until it is
// sent an abort undoes it, by its txid.
func (m *Maker) chosen(ctx context.Context, args wallet.CreateActionArgs) (*transaction.Transaction, []byte, error) {
	res, err := m.Wallet.CreateAction(ctx, args, m.Originator)
	if err != nil {
		return nil, nil, fmt.Errorf("walletsheet: %w", err)
	}
	if res == nil {
		return nil, nil, fmt.Errorf("%w: the wallet answered nothing", ErrChanged)
	}
	if st := res.SignableTransaction; st != nil && len(st.Reference) > 0 {
		return nil, st.Reference, fmt.Errorf("%w: the wallet asks for signatures, and nothing here is the caller's to sign", ErrChanged)
	}
	tx, err := parse(res.Tx)
	if err != nil {
		var ref []byte
		if res.Txid != (chainhash.Hash{}) {
			ref = []byte(res.Txid.String())
		}
		return nil, ref, err
	}
	return tx, []byte(tx.TxID().String()), nil
}

// named has the wallet build the transaction on coins, reads it before
// anything is signed, and signs for them. The answer is the wallet's
// transaction on the caller's own copies of the coins, with their whole
// ancestry.
func (m *Maker) named(ctx context.Context, args wallet.CreateActionArgs, coins []Coin) (*transaction.Transaction, []byte, error) {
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
	draft, err := parse(res.SignableTransaction.Tx)
	if err != nil {
		return nil, ref, err
	}
	if err := shape(draft, args.Outputs, coins); err != nil {
		return nil, ref, err
	}
	spends, err := m.unlock(ctx, draft, coins)
	if err != nil {
		return nil, ref, err
	}
	signed, err := m.Wallet.SignAction(ctx, wallet.SignActionArgs{Reference: ref,
		Spends:  spends,
		Options: &wallet.SignActionOptions{NoSend: &yes, AcceptDelayedBroadcast: &no}}, m.Originator)
	if err != nil {
		return nil, ref, fmt.Errorf("walletsheet: %w", err)
	}
	if signed == nil {
		return nil, ref, fmt.Errorf("%w: the wallet answered nothing signed", ErrChanged)
	}
	tx, err := parse(signed.Tx)
	if err != nil {
		return nil, ref, err
	}
	if err := shape(tx, args.Outputs, coins); err != nil {
		return nil, ref, err
	}
	attach(tx, coins)
	return tx, ref, nil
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

// unlock signs for the named coins, which are all of tx's inputs. What a
// signature commits to the value of is the caller's own copy of a coin, not
// the wallet's word.
func (m *Maker) unlock(ctx context.Context, tx *transaction.Transaction, coins []Coin) (map[uint32]wallet.SignActionSpend, error) {
	attach(tx, coins)
	spends := make(map[uint32]wallet.SignActionSpend, len(tx.Inputs))
	for i := range uint32(len(tx.Inputs)) { //nolint:gosec // a transaction's inputs
		coin := spentBy(tx.Inputs[i], coins)
		pub, lock, err := m.coinKey(ctx, coin.KeyID)
		if err != nil {
			return nil, err
		}
		if src := coin.Tx.Outputs[coin.Vout]; src.LockingScript == nil || !src.LockingScript.Equals(lock) {
			return nil, fmt.Errorf("walletsheet: the coin is not locked to the wallet's key %q", coin.KeyID)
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
// wallet's list can. Never abort one that was journaled as sending.
func (m *Maker) Abort(ctx context.Context, txid chainhash.Hash) error {
	if err := m.validate(); err != nil {
		return err
	}
	if err := m.Journal(Event{Kind: EventAborting, Compartment: m.Compartment.Name, Txid: txid}); err != nil {
		return fmt.Errorf("walletsheet: journal: %w", err)
	}
	return m.abort(ctx, []byte(txid.String()))
}

func (m *Maker) abort(ctx context.Context, ref []byte) error {
	// A caller that gave up still wants its coins back.
	res, err := m.Wallet.AbortAction(context.WithoutCancel(ctx), wallet.AbortActionArgs{Reference: ref}, m.Originator)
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
// those it journaled and wants.
func (m *Maker) Unsent(ctx context.Context) ([]chainhash.Hash, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	var ids []chainhash.Hash
	// A wallet answers ten, oldest first, unless asked for more, so the
	// newest, which a stopped run left, are on the last page.
	for read := uint32(0); ; {
		limit, offset := uint32(pageSize), read
		res, err := m.Wallet.ListActions(ctx, wallet.ListActionsArgs{Labels: []string{Label, m.Compartment.label()},
			LabelQueryMode: wallet.QueryModeAll, Limit: &limit, Offset: &offset}, m.Originator)
		if err != nil {
			return nil, fmt.Errorf("walletsheet: list: %w", err)
		}
		if res == nil {
			return nil, errors.New("walletsheet: the wallet answered no list")
		}
		for _, a := range res.Actions {
			if a.Status == wallet.ActionStatusNoSend && !slices.Contains(ids, a.Txid) {
				ids = append(ids, a.Txid)
			}
		}
		read += uint32(len(res.Actions)) //nolint:gosec // a page
		if len(res.Actions) == 0 || read >= res.TotalActions {
			return ids, nil
		}
	}
}

// CoinsHeld is the compartment's coins as the wallet's basket has them: what
// finds them again when the journal is gone. The change of a sheet held unsent
// is among them, and is gone if that sheet is aborted.
func (m *Maker) CoinsHeld(ctx context.Context) ([]Coin, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	var coins []Coin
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
		if len(res.Outputs) > 0 {
			beef, _, _, err := guard.ParseBEEF(res.BEEF, guard.DefaultBound)
			if err != nil {
				return nil, fmt.Errorf("walletsheet: the coins' transactions: %w", err)
			}
			for _, o := range res.Outputs {
				if !o.Spendable {
					continue
				}
				tx := beef.FindAtomicTransaction(o.Outpoint.Txid.String())
				if tx == nil || uint64(o.Outpoint.Index) >= uint64(len(tx.Outputs)) || o.CustomInstructions == "" {
					return nil, fmt.Errorf("walletsheet: coin %s.%d came without its transaction or its key id", o.Outpoint.Txid, o.Outpoint.Index)
				}
				coins = append(coins, Coin{Tx: tx, Vout: o.Outpoint.Index, KeyID: o.CustomInstructions})
			}
		}
		read += uint32(len(res.Outputs)) //nolint:gosec // a page
		if len(res.Outputs) == 0 || read >= res.TotalOutputs {
			return coins, nil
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
func (m *Maker) BackScript(ctx context.Context, keyID string) (*script.Script, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	_, lock, err := m.coinKey(ctx, keyID)
	return lock, err
}

// Take puts output vout of tx, locked by BackScript under keyID, into the
// compartment's basket. tx carries its proof or its ancestry. Taking a coin
// the wallet already has is the wallet's to refuse: see CoinsHeld.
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
