// Package testchain is a local stand-in for the chain an application's
// tests and local trials run against: a chain that mines what it is sent,
// served as a node's JSON-RPC (generatetoaddress, sendrawtransaction,
// getinfo) and asset API, as an ARC-compatible broadcaster under /arcade,
// as a fabric ingress (Ingress), as a header source in the overlay
// bridge's native shape (/v1/root/<height>, /v1/tip), and as a chaintracks
// v2 service under /chaintracks/v2 and /arcade/chaintracks/v2 (Arcade's
// place for it). It is also a chain tracker. It checks what it is sent as
// a node would in the ways that matter here: inputs exist and are unspent,
// coinbase is mature, scripts verify, and nothing non-final is mined.
//
// Each transaction is mined in a block of its own, beside a fixed sibling,
// so every proof is one level deep and every header is a root the chain
// computed. Every height has an 80-byte header whose hash is the block's
// hash on every route: the headers above the start height chain, each
// naming the one before, and those at or below it are empty stand-ins that
// name none. A header's work is regtest's (bits 207fffff), so its hash
// meets its own target and nothing more. There is no real block.
//
// It is a test helper that lives outside a _test file so that several
// modules can share it. Nothing here is for real use, and nothing that
// moves value should import it.
package testchain

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/bsv-blockchain/go-sdk/block"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
)

// CoinbaseValue is what each mined block pays.
const CoinbaseValue = 5_000_000_000

// Maturity is the depth at which coinbase may be spent.
const Maturity = 100

// ErrAlreadyKnown is Send refusing, with RefuseKnown set, a transaction the
// chain already holds. Its text is one a node's sendrawtransaction answers
// for a transaction it already has.
var ErrAlreadyKnown = errors.New("txn-already-known")

// Chain is the local chain.
type Chain struct {
	mu             sync.Mutex
	ingressRefused atomic.Int64
	height         uint32
	start          uint32
	allMade        bool // every header at or below the tip made once (blockAt)
	roots          map[uint32]chainhash.Hash
	headers        map[uint32]*block.Header
	heights        map[chainhash.Hash]uint32 // a header's hash to its height
	txs            map[string]*transaction.Transaction
	mined          map[string]uint32
	cbAt           map[string]uint32 // coinbase txid to height
	utxo           map[transaction.Outpoint]*transaction.TransactionOutput
	spent          map[transaction.Outpoint]string // outpoint to the txid spending it
	rejected       map[string]string               // txid to why arcade refused it
	pending        []string
	// Hold keeps accepted transactions unmined until Mine; otherwise each
	// is mined as it is accepted. HoldIf holds only those it answers true
	// for.
	Hold   bool
	HoldIf func(tx *transaction.Transaction) bool
	// Refuse, when set, is asked about each transaction sent; a non-empty
	// answer refuses it with that reason. It is called without the chain
	// lock, so it may block.
	Refuse func(tx *transaction.Transaction) string
	// Busy, when set, is asked about each transaction sent through the RPC
	// or arcade; true answers 503, which refuses nothing: a transient
	// failure the sender tries again.
	Busy func(tx *transaction.Transaction) bool
	// RefuseKnown makes Send refuse a transaction the chain already holds,
	// with ErrAlreadyKnown, as a node's sendrawtransaction may refuse one it
	// has in its mempool or in a block. Without it Send takes such a
	// transaction again and does nothing. The broadcaster under /arcade is
	// not
	// changed by it: it answers the status of a transaction it holds, as an
	// ARC-compatible broadcaster does.
	RefuseKnown bool
	// Sent counts the transactions accepted.
	Sent int
}

// New is a chain whose tip is at height start.
func New(start uint32) *Chain {
	return &Chain{height: start, start: start, roots: map[uint32]chainhash.Hash{},
		headers: map[uint32]*block.Header{}, heights: map[chainhash.Hash]uint32{},
		txs: map[string]*transaction.Transaction{}, mined: map[string]uint32{}, cbAt: map[string]uint32{},
		utxo: map[transaction.Outpoint]*transaction.TransactionOutput{}, spent: map[transaction.Outpoint]string{}, rejected: map[string]string{}}
}

// Bits is the compact target every header claims: regtest's, the least
// work a header can carry.
const Bits = 0x207fffff

// GenesisTime is the time in the header at height 0; each height after it
// is ten minutes later, so a chain's headers are the same every run.
const GenesisTime = 1231006505

var target = func() *big.Int {
	t := big.NewInt(Bits & 0x007fffff)
	return t.Lsh(t, 8*(Bits>>24-3))
}()

// headerLocked is the header at height h (at or below the tip), made the
// first time it is asked for. Above the start height a header names the
// one before and carries the root of the block mined there; at or below
// it, an empty block's header names none and its root is zero, which no
// proof computes. The nonce is the first whose hash meets the target.
func (c *Chain) headerLocked(h uint32) *block.Header {
	if hd, ok := c.headers[h]; ok {
		return hd
	}
	if h > c.height {
		// Every caller asks for a height at or below the tip; a header
		// above it would chain through billions of heights.
		panic(fmt.Sprintf("testchain: header %d above the tip %d", h, c.height))
	}
	// Made from the lowest height still missing up, not by recursion: a
	// chain is as deep as it is high.
	low := h
	for low > c.start {
		if _, ok := c.headers[low-1]; ok {
			break
		}
		low--
	}
	for i := low; i <= h; i++ {
		c.makeHeaderLocked(i)
	}
	return c.headers[h]
}

// makeHeaderLocked makes the header at height h, whose parent (above the
// start height) is made already.
func (c *Chain) makeHeaderLocked(h uint32) {
	hd := &block.Header{Version: 1, Timestamp: GenesisTime + 600*h, Bits: Bits}
	if h > c.start {
		hd.PrevHash = c.headers[h-1].Hash()
		hd.MerkleRoot = c.roots[h]
	}
	for ; ; hd.Nonce++ {
		hash := hd.Hash()
		if hashNumber(hash).Cmp(target) <= 0 {
			c.heights[hash] = h
			break
		}
	}
	c.headers[h] = hd
}

// hashNumber is a hash read as the number a target bounds.
func hashNumber(h chainhash.Hash) *big.Int {
	var r [32]byte
	for i := range h {
		r[31-i] = h[i]
	}
	return new(big.Int).SetBytes(r[:])
}

// blockHashLocked is the hash of the block at height h, in display hex.
func (c *Chain) blockHashLocked(h uint32) string {
	hash := c.headerLocked(h).Hash()
	return hash.String()
}

// blockAt is the height of a block hash at or below the tip: every height
// has a block, those at or below the start height empty ones. A hash is
// known once its header has been made, which it is before it is answered.
func (c *Chain) blockAt(hash string) (uint32, bool) {
	ch, err := chainhash.NewHashFromHex(hash)
	if err != nil || len(hash) != 64 {
		return 0, false
	}
	h, ok := c.heights[*ch]
	if !ok && !c.allMade {
		// A hash a client kept from before a restart: every header is made
		// once, so a hash the chain has answered is known again.
		c.headerLocked(c.height)
		for i := uint32(0); i <= c.start && i <= c.height; i++ {
			c.headerLocked(i)
		}
		c.allMade = true
		h, ok = c.heights[*ch]
	}
	return h, ok && h <= c.height
}

// Height is the tip.
func (c *Chain) Height() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.height
}

// proof places txid at offset 1 of a two-transaction block at height.
func proof(txid *chainhash.Hash, height uint32) *transaction.MerklePath {
	sibling := chainhash.Hash(bytes.Repeat([]byte{0x33}, 32))
	isTxid := true
	return transaction.NewMerklePath(height, [][]*transaction.PathElement{{
		{Offset: 0, Hash: &sibling},
		{Offset: 1, Hash: txid, Txid: &isTxid},
	}})
}

// mineLocked puts txid in a block of its own at the next height.
func (c *Chain) mineLocked(txid string) {
	c.height++
	id, _ := chainhash.NewHashFromHex(txid)
	root, err := proof(id, c.height).ComputeRoot(id)
	if err != nil {
		panic(err)
	}
	c.roots[c.height] = *root
	c.mined[txid] = c.height
	c.headerLocked(c.height)
}

// Mine mines every accepted transaction still waiting, each in its own
// block, and returns how many.
func (c *Chain) Mine() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.pending)
	for _, id := range c.pending {
		c.mineLocked(id)
	}
	c.pending = nil
	return n
}

// SetHold sets Hold while the chain serves.
func (c *Chain) SetHold(hold bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Hold = hold
}

// SetHoldIf sets HoldIf while the chain serves.
func (c *Chain) SetHoldIf(f func(tx *transaction.Transaction) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.HoldIf = f
}

// SetRefuseKnown sets RefuseKnown while the chain serves.
func (c *Chain) SetRefuseKnown(refuse bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.RefuseKnown = refuse
}

// Waiting is how many accepted transactions are not yet mined.
func (c *Chain) Waiting() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

// Proof is txid's proof and height, if it mined.
func (c *Chain) Proof(txid string) (*transaction.MerklePath, uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.mined[txid]
	if !ok {
		return nil, 0, false
	}
	id, _ := chainhash.NewHashFromHex(txid)
	return proof(id, h), h, true
}

// Mined reports whether txid is in a block.
func (c *Chain) Mined(txid string) bool {
	_, _, ok := c.Proof(txid)
	return ok
}

// Tx is a transaction the chain knows.
func (c *Chain) Tx(txid string) *transaction.Transaction {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.txs[txid]
}

// Txids are the txids of every transaction the chain holds, sorted.
func (c *Chain) Txids() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	ids := make([]string, 0, len(c.txs))
	for id := range c.txs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Generate mines n blocks whose coinbase pays addr, and returns their
// hashes. Waiting transactions are mined first.
// Coinbase: only on this in-process test chain (development and tests).
func (c *Chain) Generate(n int, addr string) ([]string, error) {
	a, err := script.NewAddressFromString(addr)
	if err != nil {
		return nil, err
	}
	lock, err := p2pkh.Lock(a)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range c.pending {
		c.mineLocked(id)
	}
	c.pending = nil
	var hashes []string
	for range n {
		cb := transaction.NewTransaction()
		var h [4]byte
		copy(h[:], []byte{byte(c.height + 1), byte((c.height + 1) >> 8), byte((c.height + 1) >> 16), byte((c.height + 1) >> 24)})
		us := script.Script(append([]byte{4}, h[:]...))
		zero := chainhash.Hash{}
		cb.AddInput(&transaction.TransactionInput{SourceTXID: &zero, SourceTxOutIndex: 0xffffffff, UnlockingScript: &us, SequenceNumber: transaction.MaxTxInSequenceNum})
		cb.AddOutput(&transaction.TransactionOutput{Satoshis: CoinbaseValue, LockingScript: lock})
		id := cb.TxID().String()
		c.txs[id] = cb
		c.mineLocked(id)
		c.cbAt[id] = c.height
		c.utxo[transaction.Outpoint{Txid: *cb.TxID(), Index: 0}] = cb.Outputs[0]
		hashes = append(hashes, c.blockHashLocked(c.height))
	}
	return hashes, nil
}

// Send takes a transaction as a node's sendrawtransaction does. A
// transaction the chain already holds is taken again with nothing done and
// no error, or, with RefuseKnown set, refused with ErrAlreadyKnown. That
// holds for a transaction SpendElsewhere displaced too: the chain keeps and
// serves it, as a node may, so it is one the chain already holds.
func (c *Chain) Send(tx *transaction.Transaction) error {
	id := tx.TxID().String()
	c.mu.Lock()
	if _, ok := c.txs[id]; ok {
		defer c.mu.Unlock()
		if c.RefuseKnown {
			return ErrAlreadyKnown
		}
		return nil
	}
	refuse := c.Refuse
	c.mu.Unlock()
	// The hook runs without the chain lock: a test hook that blocks must not
	// stall every other caller of the chain while it waits.
	if refuse != nil {
		if why := refuse(tx); why != "" {
			return fmt.Errorf("refused: %s", why)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.txs[id]; ok {
		if c.RefuseKnown {
			return ErrAlreadyKnown
		}
		return nil
	}
	for _, in := range tx.Inputs {
		if tx.LockTime != 0 && in.SequenceNumber != transaction.MaxTxInSequenceNum {
			return fmt.Errorf("non-final: locktime %d with a non-final input", tx.LockTime)
		}
	}
	for i, in := range tx.Inputs {
		op := transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}
		prev, ok := c.utxo[op]
		if !ok {
			return fmt.Errorf("missing or spent input %d: %s", i, op.String())
		}
		if at, cb := c.cbAt[in.SourceTXID.String()]; cb && c.height+1-at < Maturity {
			return fmt.Errorf("input %d spends immature coinbase", i)
		}
		if err := interpreter.NewEngine().Execute(
			interpreter.WithTx(tx, i, prev),
			interpreter.WithForkID(),
			interpreter.WithAfterGenesis(),
			interpreter.WithAfterChronicle(),
		); err != nil {
			return fmt.Errorf("input %d: script: %w", i, err)
		}
	}
	for _, in := range tx.Inputs {
		op := transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}
		delete(c.utxo, op)
		c.spent[op] = tx.TxID().String()
	}
	for i, o := range tx.Outputs {
		c.utxo[transaction.Outpoint{Txid: *tx.TxID(), Index: uint32(i)}] = o //nolint:gosec // an output index
	}
	c.txs[id] = tx
	c.Sent++
	if c.Hold || (c.HoldIf != nil && c.HoldIf(tx)) {
		c.pending = append(c.pending, id)
	} else {
		c.mineLocked(id)
	}
	return nil
}

// IsValidRootForHeight is the chain as a chain tracker.
func (c *Chain) IsValidRootForHeight(_ context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	want, ok := c.roots[height]
	return ok && root != nil && *root == want, nil
}

// CurrentHeight is the tip.
func (c *Chain) CurrentHeight(context.Context) (uint32, error) { return c.Height(), nil }

// ServeHTTP serves the node's JSON-RPC at /rpc, its asset API under
// /api/v1/, the header source at /v1/root/<height> and /v1/tip, and the
// broadcaster under /arcade/.
func (c *Chain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/rpc":
		c.rpc(w, r)
	case p == "/v1/tip":
		c.mu.Lock()
		h, hash := c.height, c.blockHashLocked(c.height)
		c.mu.Unlock()
		writeJSON(w, map[string]any{"height": h, "hash": hash})
	case strings.HasPrefix(p, "/v1/root/"):
		h, err := strconv.ParseUint(strings.TrimPrefix(p, "/v1/root/"), 10, 32)
		c.mu.Lock()
		root, ok := c.roots[uint32(h)]
		c.mu.Unlock()
		if err != nil || !ok {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, map[string]any{"height": h, "merkleRoot": root.String()})
	case strings.HasPrefix(p, "/api/v1/"):
		c.asset(w, r, strings.TrimPrefix(p, "/api/v1/"))
	case strings.HasPrefix(p, "/chaintracks/v2/"):
		c.chaintracks(w, r, strings.TrimPrefix(p, "/chaintracks/v2"))
	case strings.HasPrefix(p, "/arcade/chaintracks/v2/"):
		c.chaintracks(w, r, strings.TrimPrefix(p, "/arcade/chaintracks/v2"))
	case strings.HasPrefix(p, "/arcade/"):
		c.arcade(w, r, strings.TrimPrefix(p, "/arcade"))
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (c *Chain) rpc(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params []any  `json:"params"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	reply := func(result any, err error) {
		if err != nil {
			writeJSON(w, map[string]any{"id": req.ID, "result": nil, "error": map[string]any{"code": -26, "message": err.Error()}})
			return
		}
		writeJSON(w, map[string]any{"id": req.ID, "result": result, "error": nil})
	}
	switch req.Method {
	case "getinfo":
		reply(map[string]any{"blocks": c.Height(), "connections": 0, "version": 1}, nil)
	case "generatetoaddress":
		n, _ := req.Params[0].(float64)
		addr, _ := req.Params[1].(string)
		hashes, err := c.Generate(int(n), addr)
		reply(hashes, err)
	case "sendrawtransaction":
		s, _ := req.Params[0].(string)
		tx, err := transaction.NewTransactionFromHex(s)
		if err != nil {
			reply(nil, err)
			return
		}
		if c.Busy != nil && c.Busy(tx) {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if err := c.Send(tx); err != nil {
			reply(nil, err)
			return
		}
		reply(tx.TxID().String(), nil)
	default:
		reply(nil, fmt.Errorf("method %q not found", req.Method))
	}
}

func (c *Chain) asset(w http.ResponseWriter, r *http.Request, p string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case p == "bestblockheader/json":
		writeJSON(w, c.assetHeader(c.height))
	case strings.HasPrefix(p, "txmeta/"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "txmeta/"), "/json")
		h, ok := c.mined[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, map[string]any{"blockHashes": []string{c.blockHashLocked(h)}, "blockHeights": []uint32{h}, "subtreeIdxs": []int{0}, "mainChainIndex": 0})
	case strings.HasPrefix(p, "merkle_proof/"):
		id := strings.TrimPrefix(p, "merkle_proof/")
		h, ok := c.mined[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		txid, _ := chainhash.NewHashFromHex(id)
		_, _ = w.Write(proof(txid, h).Bytes())
	case strings.HasPrefix(p, "utxos/"):
		// The node's UTXO view of a transaction: each output's status, and
		// its spender once spent.
		tx, ok := c.txs[strings.TrimSuffix(strings.TrimPrefix(p, "utxos/"), "/json")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		outs := []map[string]any{}
		for i := range tx.Outputs {
			o := map[string]any{"txid": tx.TxID().String(), "vout": i, "status": "OK"}
			if by, ok := c.spent[transaction.Outpoint{Txid: *tx.TxID(), Index: uint32(i)}]; ok { //nolint:gosec // an output index
				o["status"], o["spendingData"] = "SPENT", map[string]any{"txId": by, "vin": 0}
			}
			outs = append(outs, o)
		}
		writeJSON(w, outs)
	case strings.HasPrefix(p, "tx/"):
		tx, ok := c.txs[strings.TrimPrefix(p, "tx/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		// As a Teranode asset API answers: Extended Format, coinbases
		// included (a zero previous output for the coinbase input).
		_, _ = w.Write(c.ef(tx))
	case strings.HasPrefix(p, "block/"):
		hash := strings.TrimSuffix(strings.TrimPrefix(p, "block/"), "/json")
		h, ok := c.blockAt(hash)
		if !ok {
			http.NotFound(w, r)
			return
		}
		type out struct {
			Satoshis      uint64 `json:"satoshis"`
			LockingScript string `json:"lockingScript"`
		}
		cb := map[string]any{"txid": "", "outputs": []out{}}
		for id, at := range c.cbAt {
			if at == h {
				tx := c.txs[id]
				outs := []out{}
				for _, o := range tx.Outputs {
					outs = append(outs, out{o.Satoshis, hex.EncodeToString(*o.LockingScript)})
				}
				cb = map[string]any{"txid": id, "outputs": outs}
			}
		}
		writeJSON(w, map[string]any{"hash": hash, "height": h, "coinbase_tx": cb})
	case p == "blocks":
		off, err := strconv.ParseUint(r.URL.Query().Get("offset"), 10, 32)
		if q := r.URL.Query().Get("offset"); q != "" && err != nil {
			http.Error(w, "bad offset", http.StatusBadRequest)
			return
		}
		if off > uint64(c.height) {
			http.NotFound(w, r)
			return
		}
		h := c.height - uint32(off)
		writeJSON(w, map[string]any{"data": []map[string]any{{"height": h, "hash": c.blockHashLocked(h)}}})
	case strings.HasPrefix(p, "header/"):
		hash := strings.TrimSuffix(strings.TrimPrefix(p, "header/"), "/json")
		h, ok := c.blockAt(hash)
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, c.assetHeader(h))
	default:
		http.NotFound(w, r)
	}
}

// assetHeader is the header at height h as a Teranode asset API answers it:
// the six fields, so a reader that hashes them (nodeapi.Header.Check) gets
// the hash beside them, the height, and hashes in display hex.
func (c *Chain) assetHeader(h uint32) map[string]any {
	hd := c.headerLocked(h)
	hash := hd.Hash()
	return map[string]any{
		"hash": hash.String(), "height": h, "version": hd.Version, "previousblockhash": hd.PrevHash.String(),
		"merkleroot": hd.MerkleRoot.String(), "time": hd.Timestamp, "bits": fmt.Sprintf("%08x", hd.Bits), "nonce": hd.Nonce,
	}
}

// ef is tx in Extended Format, each input carrying the output it spends
// (a zero output when the chain does not hold it, as for a coinbase).
func (c *Chain) ef(tx *transaction.Transaction) []byte {
	cp, err := transaction.NewTransactionFromBytes(tx.Bytes())
	if err != nil {
		panic(err)
	}
	for _, in := range cp.Inputs {
		out := &transaction.TransactionOutput{LockingScript: &script.Script{}}
		if src, ok := c.txs[in.SourceTXID.String()]; ok && int(in.SourceTxOutIndex) < len(src.Outputs) {
			out = src.Outputs[in.SourceTxOutIndex]
		}
		in.SetSourceTxOutput(out)
	}
	b, err := cp.EF()
	if err != nil {
		panic(err)
	}
	return b
}

// Ingress is a fabric ingress as publish.TCPIngress writes to:
// one transaction per connection, in Extended Format only, handed to Send.
// A raw transaction, or one whose inputs do not carry the outputs they
// spend, is refused (its connection is closed and it is counted), as a
// settlement leg that takes EF refuses it. It serves until l is closed.
func (c *Chain) Ingress(l net.Listener) {
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				b, err := io.ReadAll(io.LimitReader(conn, 8<<20))
				if err != nil || len(b) < 10 || !bytes.Equal(b[4:10], []byte{0, 0, 0, 0, 0, 0xef}) {
					c.ingressRefused.Add(1)
					return
				}
				tx, err := transaction.NewTransactionFromBytes(b)
				if err != nil {
					c.ingressRefused.Add(1)
					return
				}
				if err := c.Send(tx); err != nil {
					c.ingressRefused.Add(1)
				}
			}()
		}
	}()
}

// arcade is an ARC-compatible broadcaster at /arcade, as publish.Arcade
// speaks to it: POST /tx takes Extended Format and answers
// the network's verdict at once (a refusal is REJECTED with the reason);
// GET /tx/{txid} answers the status, MINED with the merkle path once it
// is. Busy answers 503 to a POST.
func (c *Chain) arcade(w http.ResponseWriter, r *http.Request, p string) {
	switch {
	case r.Method == http.MethodPost && p == "/tx":
		b, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
		if err != nil || len(b) < 10 || !bytes.Equal(b[4:10], []byte{0, 0, 0, 0, 0, 0xef}) {
			http.Error(w, `{"title":"not extended format"}`, 460)
			return
		}
		tx, err := transaction.NewTransactionFromBytes(b)
		if err != nil {
			http.Error(w, `{"title":"malformed transaction"}`, 461)
			return
		}
		if c.Busy != nil && c.Busy(tx) {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		id := tx.TxID().String()
		// A transaction the broadcaster holds is answered with its status,
		// whatever RefuseKnown says of the node.
		c.mu.Lock()
		_, known := c.txs[id]
		c.mu.Unlock()
		if known {
			writeJSON(w, c.arcadeStatus(id))
			return
		}
		if err := c.Send(tx); err != nil {
			c.mu.Lock()
			c.rejected[id] = err.Error()
			c.mu.Unlock()
			writeJSON(w, map[string]any{"txid": id, "txStatus": "REJECTED", "extraInfo": err.Error()})
			return
		}
		writeJSON(w, c.arcadeStatus(id))
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/tx/"):
		id := strings.TrimPrefix(p, "/tx/")
		c.mu.Lock()
		why, refused := c.rejected[id]
		_, known := c.txs[id]
		c.mu.Unlock()
		switch {
		case known:
			writeJSON(w, c.arcadeStatus(id))
		case refused:
			writeJSON(w, map[string]any{"txid": id, "txStatus": "REJECTED", "extraInfo": why})
		default:
			http.NotFound(w, r)
		}
	default:
		http.NotFound(w, r)
	}
}

func (c *Chain) arcadeStatus(id string) map[string]any {
	st := map[string]any{"txid": id, "txStatus": "SEEN_ON_NETWORK"}
	if mp, h, ok := c.Proof(id); ok {
		c.mu.Lock()
		hash := c.blockHashLocked(h)
		c.mu.Unlock()
		st["txStatus"], st["blockHeight"], st["blockHash"], st["merklePath"] = "MINED", h, hash, mp.Hex()
	}
	return st
}

// chaintracks is a chaintracks v2 service, as a wallet-toolbox wallet's
// chaintracks client (go-chaintracks client.Client) and bcommon's headers
// client read it, in bheaderd's shapes: GET /tip and GET /header/height/{h}
// and /header/hash/{hash} answer a header object, GET /height {"height"}.
// An unknown height or hash is 404, a malformed one 400.
func (c *Chain) chaintracks(w http.ResponseWriter, r *http.Request, p string) {
	if r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case p == "/height":
		writeJSON(w, map[string]any{"height": c.height})
	case p == "/tip":
		w.Header().Set("X-Block-Height", strconv.FormatUint(uint64(c.height), 10))
		writeJSON(w, c.headerObject(c.height))
	case strings.HasPrefix(p, "/header/height/"):
		h, err := strconv.ParseUint(strings.TrimPrefix(p, "/header/height/"), 10, 32)
		switch {
		case err != nil:
			writeStatus(w, http.StatusBadRequest, map[string]any{"error": "Invalid height parameter"})
		case h > uint64(c.height):
			writeStatus(w, http.StatusNotFound, map[string]any{"error": "Header not found"})
		default:
			writeJSON(w, c.headerObject(uint32(h)))
		}
	case strings.HasPrefix(p, "/header/hash/"):
		arg := strings.TrimPrefix(p, "/header/hash/")
		if _, err := chainhash.NewHashFromHex(arg); err != nil || len(arg) != 64 {
			writeStatus(w, http.StatusBadRequest, map[string]any{"error": "Invalid hash parameter"})
			return
		}
		h, ok := c.blockAt(arg)
		if !ok {
			writeStatus(w, http.StatusNotFound, map[string]any{"error": "Header not found"})
			return
		}
		writeJSON(w, c.headerObject(h))
	default:
		http.NotFound(w, r)
	}
}

// headerObject is the header at height h as chaintracks answers it: the
// six fields, the height and the hash, hashes in display hex.
func (c *Chain) headerObject(h uint32) map[string]any {
	hd := c.headerLocked(h)
	hash := hd.Hash()
	return map[string]any{
		"version": hd.Version, "previousHash": hd.PrevHash.String(), "merkleRoot": hd.MerkleRoot.String(),
		"time": hd.Timestamp, "bits": hd.Bits, "nonce": hd.Nonce, "height": h, "hash": hash.String(),
	}
}

func writeStatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// SpendElsewhere marks output vout of txid spent by the transaction by, as
// a competing spend the chain took from someone else would: the output is
// gone and the UTXO view names by as its spender.
func (c *Chain) SpendElsewhere(txid string, vout uint32, by string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, _ := chainhash.NewHashFromHex(txid)
	op := transaction.Outpoint{Txid: *h, Index: vout}
	delete(c.utxo, op)
	c.spent[op] = by
}

// IngressRefused is how many submissions the ingress refused.
func (c *Chain) IngressRefused() int64 { return c.ingressRefused.Load() }
