package bca_test

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/bsv-blockchain/go-sdk/block"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bca"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/headerwork"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/testchain"
)

const (
	originator = "bca.test"
	labBits    = 8
)

var prefix = [bca.PrefixSize]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1}

type counter struct{ b byte }

func (c *counter) Read(p []byte) (int, error) {
	for i := range p {
		c.b++
		p[i] = c.b
	}
	return len(p), nil
}

// rig is one registration mined in a block of two on a store of headers.
type rig struct {
	w        *wallet.CompletedProtoWallet
	identity *ec.PublicKey
	tree     *bca.ModifierTree
	store    *headerwork.Store
	height   uint32
	cert     *bca.Cert
	addr     netip.Addr
}

func (r *rig) params() bca.Params { return bca.Lab(bca.FromStore(r.store), labBits) }

func newWallet(t *testing.T, k *ec.PrivateKey) *wallet.CompletedProtoWallet {
	t.Helper()
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// mine puts tx in a block of two at height, grinds its header to labBits
// and registers the header.
func mine(t *testing.T, store *headerwork.Store, height uint32, tx []byte) ([bca.HeaderSize]byte, *transaction.MerklePath) {
	t.Helper()
	txid := chainhash.DoubleHashH(tx)
	sibling := chainhash.Hash(bytes.Repeat([]byte{0x33}, 32))
	isTxid := true
	mp := transaction.NewMerklePath(height, [][]*transaction.PathElement{{
		{Offset: 0, Hash: &txid, Txid: &isTxid},
		{Offset: 1, Hash: &sibling},
	}})
	root, err := mp.ComputeRoot(&txid)
	if err != nil {
		t.Fatal(err)
	}
	h := &block.Header{Version: 1, MerkleRoot: *root, Timestamp: 1_700_000_000, Bits: 0x207fffff}
	if _, err := headerwork.Grind(h, labBits); err != nil {
		t.Fatal(err)
	}
	store.RegisterHeader(height, h)
	return [bca.HeaderSize]byte(h.Bytes()), mp
}

// registering is a transaction with one input and the given outputs.
func registering(t *testing.T, outs ...*script.Script) []byte {
	t.Helper()
	tx := transaction.NewTransaction()
	src := chainhash.Hash(bytes.Repeat([]byte{0x11}, 32))
	tx.AddInput(&transaction.TransactionInput{SourceTXID: &src, SourceTxOutIndex: 0, UnlockingScript: &script.Script{}, SequenceNumber: 0xffffffff})
	for _, s := range outs {
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: s})
	}
	other, _ := script.NewFromHex("76a914" + "00112233445566778899aabbccddeeff00112233" + "88ac")
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 5000, LockingScript: other})
	return tx.Bytes()
}

func newRig(t *testing.T) *rig {
	t.Helper()
	ctx := context.Background()
	r := &rig{w: newWallet(t, goldentest.FixedKey()), store: headerwork.NewStore(), height: 700}
	id, err := r.w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	if err != nil {
		t.Fatal(err)
	}
	r.identity = id.PublicKey
	if r.tree, err = bca.GenerateModifiers(&counter{}, 5); err != nil {
		t.Fatal(err)
	}
	lock, err := bca.NewRegistration(r.identity, r.tree.Root(), prefix).Lock(ctx, r.w, originator)
	if err != nil {
		t.Fatal(err)
	}
	r.cert = r.certFor(t, registering(t, lock), 3)
	if r.addr, err = bca.Generate(r.cert); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) certFor(t *testing.T, tx []byte, mod int) *bca.Cert {
	t.Helper()
	r.height++
	hdr, mp := mine(t, r.store, r.height, tx)
	proof, err := r.tree.Proof(mod)
	if err != nil {
		t.Fatal(err)
	}
	c := &bca.Cert{Modifier: r.tree.Modifier(mod), Prefix: prefix, Header: hdr, Tx: tx, TxProof: mp, ModifierProof: proof}
	copy(c.PublicKey[:], r.identity.Compressed())
	// The registrant accepts the outpoint of whatever registration the
	// transaction holds (output 0 when it holds none that reads), so a case
	// is refused for its own reason and not for want of an acceptance.
	var vout uint32
	if parsed, err := transaction.NewTransactionFromBytes(tx); err == nil {
		if _, at, err := bca.FindRegistration(parsed); err == nil {
			vout = at
		}
	}
	if c.Acceptance, err = bca.SignOutpoint(context.Background(), r.w, originator, chainhash.DoubleHashH(tx), vout); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestVerify(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if err := bca.Verify(ctx, r.addr, r.identity, r.cert, r.params()); err != nil {
		t.Fatal(err)
	}
	a := r.addr.As16()
	if [8]byte(a[:8]) != prefix || a[8]&0x03 != 0 {
		t.Fatalf("address %v: not under the prefix, or u and g set", r.addr)
	}
	// Every modifier of the tree gives an address of its own.
	seen := map[netip.Addr]bool{r.addr: true}
	for i := 0; i < r.tree.Len(); i++ {
		c := *r.cert
		c.Modifier = r.tree.Modifier(i)
		c.ModifierProof, _ = r.tree.Proof(i)
		addr, err := bca.Generate(&c)
		if err != nil {
			t.Fatal(err)
		}
		if err := bca.Verify(ctx, addr, r.identity, &c, r.params()); err != nil {
			t.Fatalf("modifier %d: %v", i, err)
		}
		seen[addr] = true
	}
	if len(seen) != r.tree.Len() {
		t.Fatalf("%d addresses from %d modifiers", len(seen), r.tree.Len())
	}
	// The collision count moves the address and still verifies, to 2.
	c := r.cert
	for i := 1; i <= bca.MaxCollisionCount; i++ {
		next, err := bca.NextCollision(c)
		if err != nil {
			t.Fatal(err)
		}
		addr, _ := bca.Generate(next)
		if addr == r.addr || bca.Verify(ctx, addr, r.identity, next, r.params()) != nil {
			t.Fatalf("collision %d: %v", i, addr)
		}
		c = next
	}
	if _, err := bca.NextCollision(c); !errors.Is(err, bca.ErrCollisionCount) {
		t.Fatalf("a fourth address: %v", err)
	}
}

type spends struct {
	by  string
	err error
}

func (s spends) Spender(context.Context, string, uint32) (string, error) { return s.by, s.err }

func flip(a netip.Addr, i int, mask byte) netip.Addr {
	b := a.As16()
	b[i] ^= mask
	return netip.AddrFrom16(b)
}

func TestRefusals(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	other := newWallet(t, otherKey())
	otherID, _ := other.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	reg := bca.NewRegistration(r.identity, r.tree.Root(), prefix)
	fields := [][]byte{bca.Tag, reg.IdentityHash[:], reg.ModifierRoot[:], reg.Prefix[:]}

	// A registration naming this identity, but locked and signed by another
	// wallet's registration key.
	foreign, err := bca.Derivation().Lock(ctx, other, originator, fields, true)
	if err != nil {
		t.Fatal(err)
	}
	// Locked to the right key, with another key's signature.
	right, _ := bca.Derivation().ExpectedLockingKey(r.identity)
	badSig := pushdrop.Script(right, fields, bytes.Repeat([]byte{0x30}, 8))
	good, _ := reg.Lock(ctx, r.w, originator)
	twice := r.certFor(t, registering(t, good, good), 0)
	none := r.certFor(t, registering(t), 0)
	foreignCert := r.certFor(t, registering(t, foreign), 0)
	badSigCert := r.certFor(t, registering(t, script.NewFromBytes(badSig)), 0)

	// The tag pushed with OP_PUSHDATA2 beside a good registration: the
	// registrant's own output written another way, refused.
	pd2 := append([]byte(nil), *good...)
	at := bytes.Index(pd2, append([]byte{3}, bca.Tag...))
	pd2 = append(append(append([]byte(nil), pd2[:at]...), 0x4d, 3, 0), pd2[at+1:]...)
	pd2Cert := r.certFor(t, registering(t, good, script.NewFromBytes(pd2)), 0)
	// A field one byte short, signed by the right key.
	shortLock, err := bca.Derivation().Lock(ctx, r.w, originator, [][]byte{bca.Tag, reg.IdentityHash[:31], reg.ModifierRoot[:], reg.Prefix[:]}, true)
	if err != nil {
		t.Fatal(err)
	}
	shortCert := r.certFor(t, registering(t, shortLock), 0)
	// Beside a good registration, tag-first outputs with another field
	// count, and one in the lock-after form: each claims the tag, so each is
	// refused, not passed over.
	extra, err := bca.Derivation().Lock(ctx, r.w, originator, append(append([][]byte(nil), fields...), []byte{1, 2}), true)
	if err != nil {
		t.Fatal(err)
	}
	extraCert := r.certFor(t, registering(t, good, extra), 0)
	fewer := pushdrop.Script(right, fields[:3], bytes.Repeat([]byte{0x30}, 8))
	fewerCert := r.certFor(t, registering(t, good, script.NewFromBytes(fewer)), 0)
	after := &script.Script{}
	for _, f := range append(append([][]byte(nil), fields...), bytes.Repeat([]byte{0x30}, 8)) {
		_ = after.AppendPushData(f)
	}
	_ = after.AppendOpcodes(script.Op2DROP, script.Op2DROP, script.OpDROP)
	_ = after.AppendPushData(right.Compressed())
	_ = after.AppendOpcodes(script.OpCHECKSIG)
	afterCert := r.certFor(t, registering(t, good, after), 0)
	// OP_RETURN and the tag's bytes unpushed: not a claim, passed over.
	opret := script.Script(append([]byte{script.OpRETURN}, bca.Tag...))
	opretCert := r.certFor(t, registering(t, good, &opret), 0)
	if err := bca.Verify(ctx, mustAddr(t, opretCert), r.identity, opretCert, r.params()); err != nil {
		t.Errorf("OP_RETURN and the tag's bytes beside a registration: %v", err)
	}

	// The copy: the registrant's lock, byte for byte, in a stranger's
	// transaction with a block of its own. Every proof holds; only the
	// acceptance is missing, and the stranger has the first registration's
	// to offer, its own key's, or the registrant's over another output.
	copyTx := append(registering(t, good), 0)
	copyTx[len(copyTx)-5]++ // another lock time: another transaction
	copyTx = copyTx[:len(copyTx)-1]
	copied := r.certFor(t, copyTx, 3)
	replayed := *copied
	replayed.Acceptance = r.cert.Acceptance
	strangers := *copied
	if strangers.Acceptance, err = bca.SignOutpoint(ctx, other, originator, chainhash.DoubleHashH(copyTx), 0); err != nil {
		t.Fatal(err)
	}
	elsewhere := *copied
	if elsewhere.Acceptance, err = bca.SignOutpoint(ctx, r.w, originator, chainhash.DoubleHashH(copyTx), 1); err != nil {
		t.Fatal(err)
	}
	if err := bca.Verify(ctx, mustAddr(t, copied), r.identity, copied, r.params()); err != nil {
		t.Fatalf("the registrant's own second registration: %v", err)
	}

	mut := func(f func(c *bca.Cert)) *bca.Cert {
		c := *r.cert
		c.Tx = append([]byte(nil), r.cert.Tx...)
		f(&c)
		return &c
	}
	empty := headerwork.NewStore()
	// The registration's own transaction on a path with another sibling: a
	// root that is not the header's.
	rootless := mut(func(c *bca.Cert) {
		txid := chainhash.DoubleHashH(c.Tx)
		other := chainhash.Hash(bytes.Repeat([]byte{0x44}, 32))
		yes := true
		c.TxProof = transaction.NewMerklePath(c.TxProof.BlockHeight, [][]*transaction.PathElement{{
			{Offset: 0, Hash: &txid, Txid: &yes},
			{Offset: 1, Hash: &other},
		}})
	})
	// Another prefix in the certificate and in the address alike, so only
	// the registration's own prefix refuses it.
	otherPrefix := mut(func(c *bca.Cert) { c.Prefix[7] ^= 1 })
	// The attack the chain check stops: the real Merkle root under another
	// header with the work the rule asks, so another address for the same
	// modifier.
	reground := mut(func(c *bca.Cert) {
		h, _ := block.NewHeaderFromBytes(c.Header[:])
		h.Timestamp++
		_, _ = headerwork.Grind(h, labBits)
		c.Header = [bca.HeaderSize]byte(h.Bytes())
	})
	cases := []struct {
		name string
		addr netip.Addr
		key  *ec.PublicKey
		cert *bca.Cert
		p    bca.Params
		want error
	}{
		{"collision count 3", r.addr, r.identity, mut(func(c *bca.Cert) { c.CollisionCount = 3 }), r.params(), bca.ErrCollisionCount},
		{"an IPv4 address", netip.MustParseAddr("192.0.2.1"), r.identity, r.cert, r.params(), bca.ErrPrefix},
		{"another prefix", flip(r.addr, 7, 1), r.identity, r.cert, r.params(), bca.ErrPrefix},
		{"another key", r.addr, otherID.PublicKey, r.cert, r.params(), bca.ErrKey},
		{"the certificate claims another identity", r.addr, otherID.PublicKey,
			mut(func(c *bca.Cert) { copy(c.PublicKey[:], otherID.PublicKey.Compressed()) }), r.params(), bca.ErrKey},
		{"a registration of another prefix", mustAddr(t, otherPrefix), r.identity, otherPrefix, r.params(), bca.ErrPrefix},
		{"a zoned address", r.addr.WithZone("eth0"), r.identity, r.cert, r.params(), bca.ErrPrefix},
		{"a registration's tag pushed another way", mustAddr(t, pd2Cert), r.identity, pd2Cert, r.params(), bca.ErrRegistration},
		{"a field one byte short", mustAddr(t, shortCert), r.identity, shortCert, r.params(), bca.ErrRegistration},
		{"a tag-first output with a field too many", mustAddr(t, extraCert), r.identity, extraCert, r.params(), bca.ErrRegistration},
		{"a tag-first output with a field too few", mustAddr(t, fewerCert), r.identity, fewerCert, r.params(), bca.ErrRegistration},
		{"the tag in the lock-after form", mustAddr(t, afterCert), r.identity, afterCert, r.params(), bca.ErrRegistration},
		{"a copy of the lock, with the first registration's acceptance", mustAddr(t, &replayed), r.identity, &replayed, r.params(), bca.ErrAcceptance},
		{"a copy of the lock, accepted by a stranger's key", mustAddr(t, &strangers), r.identity, &strangers, r.params(), bca.ErrAcceptance},
		{"an acceptance of another output", mustAddr(t, &elsewhere), r.identity, &elsewhere, r.params(), bca.ErrAcceptance},
		{"an acceptance with a high S", r.addr, r.identity, mut(func(c *bca.Cert) { c.Acceptance = highS(t, c.Acceptance) }), r.params(), bca.ErrAcceptance},
		{"no acceptance", r.addr, r.identity, mut(func(c *bca.Cert) { c.Acceptance = nil }), r.params(), bca.ErrAcceptance},
		{"a path to another root", r.addr, r.identity, rootless, r.params(), bca.ErrTxProof},
		{"another hash bit in the first byte", flip(r.addr, 8, 0x10), r.identity, r.cert, r.params(), bca.ErrMismatch},
		{"a transaction that does not parse", r.addr, r.identity, mut(func(c *bca.Cert) { c.Tx = c.Tx[:20] }), r.params(), bca.ErrMalformed},
		{"no registration", mustAddr(t, none), r.identity, none, r.params(), bca.ErrRegistration},
		{"two registrations", mustAddr(t, twice), r.identity, twice, r.params(), bca.ErrRegistration},
		{"locked to another wallet's key", mustAddr(t, foreignCert), r.identity, foreignCert, r.params(), bca.ErrConsent},
		{"a signature that does not verify", mustAddr(t, badSigCert), r.identity, badSigCert, r.params(), bca.ErrConsent},
		{"a proof of another transaction", r.addr, r.identity, mut(func(c *bca.Cert) { c.TxProof = none.TxProof }), r.params(), bca.ErrTxProof},
		{"no header source", r.addr, r.identity, r.cert, bca.Params{Rule: bca.RuleLab, LabZeroBits: labBits}, bca.ErrParams},
		{"a header source without the height", r.addr, r.identity, r.cert, bca.Lab(bca.FromStore(empty), labBits), bca.ErrChain},
		{"a reground header, with the address it gives", mustAddr(t, reground), r.identity, reground, r.params(), bca.ErrChain},
		{"a modifier outside the tree", r.addr, r.identity, mut(func(c *bca.Cert) { c.Modifier[0] ^= 1 }), r.params(), bca.ErrModifierProof},
		{"too little work for the lab rule", r.addr, r.identity, r.cert, bca.Lab(bca.FromStore(r.store), 200), bca.ErrWork},
		{"the mainnet rule on a lab header", r.addr, r.identity, r.cert, bca.Mainnet(bca.FromStore(r.store)), bca.ErrWork},
		{"another interface id", flip(r.addr, 15, 1), r.identity, r.cert, r.params(), bca.ErrMismatch},
		{"a withdrawn registration", r.addr, r.identity, r.cert, withSpends(r.params(), spends{by: "ab"}), bca.ErrWithdrawn},
		{"a view of spends that fails", r.addr, r.identity, r.cert, withSpends(r.params(), spends{err: errors.New("down")}), bca.ErrSpendView},
		{"lab zero bits 0", r.addr, r.identity, r.cert, bca.Lab(bca.FromStore(r.store), 0), bca.ErrParams},
	}
	for _, c := range cases {
		err := bca.Verify(ctx, c.addr, c.key, c.cert, c.p)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// The bits Hash1 does not cover: sec (under the lab rule, any), u and g.
	for _, a := range []netip.Addr{flip(r.addr, 8, 0x20), flip(r.addr, 8, 0x02), flip(r.addr, 8, 0x01)} {
		if err := bca.Verify(ctx, a, r.identity, r.cert, r.params()); err != nil {
			t.Errorf("%v differs from %v only in bits Hash1 does not cover: %v", a, r.addr, err)
		}
	}
	if err := bca.Verify(ctx, r.addr, r.identity, r.cert, withSpends(r.params(), spends{})); err != nil {
		t.Errorf("an unspent registration: %v", err)
	}
}

func withSpends(p bca.Params, s bca.SpendView) bca.Params {
	p.Spends = s
	return p
}

func mustAddr(t *testing.T, c *bca.Cert) netip.Addr {
	t.Helper()
	a, err := bca.Generate(c)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestLockRefusesAnotherIdentity(t *testing.T) {
	r := newRig(t)
	other := newWallet(t, otherKey())
	reg := bca.NewRegistration(r.identity, r.tree.Root(), prefix)
	if _, err := reg.Lock(context.Background(), other, originator); !errors.Is(err, bca.ErrParams) {
		t.Fatalf("a wallet locked a registration of another identity: %v", err)
	}
}

func TestEncoding(t *testing.T) {
	r := newRig(t)
	b, err := r.cert.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var c bca.Cert
	if err := c.UnmarshalBinary(b); err != nil {
		t.Fatal(err)
	}
	b2, _ := c.MarshalBinary()
	if !bytes.Equal(b, b2) {
		t.Fatal("the encoding does not round-trip")
	}
	if err := bca.Verify(context.Background(), r.addr, r.identity, &c, r.params()); err != nil {
		t.Fatalf("a decoded certificate: %v", err)
	}
	txAt := 4 + 16 + 33 + 8 + 1 + 80
	bad := map[string][]byte{
		"empty":              nil,
		"version 1":          append([]byte{'c', 'a', 'c', 1}, b[4:]...),
		"short":              b[:len(b)-1],
		"a byte after":       append(append([]byte(nil), b...), 0),
		"collision count 3":  set(b, 4+16+33+8, 3),
		"not a key":          set(b, 4+16, 0x05),
		"a non-minimal size": append(append(append([]byte(nil), b[:txAt]...), 0xfe, byte(len(r.cert.Tx)), byte(len(r.cert.Tx)>>8), 0, 0), b[txAt+3:]...),
	}
	if len(r.cert.Tx) < 0xfd {
		t.Fatal("the rig's transaction is too short for the non-minimal case")
	}
	proofAt := txAt + 3 + len(r.cert.Tx)
	proofLen := int(b[proofAt])
	if proofLen >= 0xfd {
		t.Fatal("the rig's proof is too long for the short non-minimal case")
	}
	bad["a non-minimal 0xfd size"] = append(append(append([]byte(nil), b[:proofAt]...), 0xfd, byte(proofLen), 0), b[proofAt+1:]...)
	modAt := proofAt + 1 + proofLen
	steps := int(b[modAt+2])
	bad["six proof steps"] = append(set(b, modAt+2, 6), make([]byte, 32*(6-steps))...)
	// The proof with its block height written as a non-minimal VarInt:
	// it parses, but is not written the one way.
	proof := b[proofAt+1 : proofAt+1+proofLen]
	if proof[0] != 0xfd {
		t.Fatal("the rig's height is not a three-byte VarInt")
	}
	loose := append([]byte{0xfe, proof[1], proof[2], 0, 0}, proof[3:]...)
	bad["a proof written another way"] = append(append(append(append([]byte(nil), b[:proofAt]...), byte(len(loose))), loose...), b[proofAt+1+proofLen:]...)
	// The acceptance: none, one cut short, and the same signature with its
	// S on the high side (valid ECDSA, but a second encoding).
	sigAt := modAt + 3 + 32*steps
	sigLen := int(b[sigAt])
	if sigAt+1+sigLen != len(b) {
		t.Fatal("the acceptance is not the last field")
	}
	bad["no acceptance"] = set(b[:sigAt+1], sigAt, 0)
	bad["an acceptance cut short"] = set(b[:len(b)-1], sigAt, byte(sigLen-1))
	high := highS(t, b[sigAt+1:])
	bad["an acceptance with a high S"] = append(append(append([]byte(nil), b[:sigAt]...), byte(len(high))), high...)
	none := *r.cert
	none.Acceptance = nil
	if _, err := none.MarshalBinary(); !errors.Is(err, bca.ErrParams) {
		t.Errorf("a certificate without an acceptance written: %v", err)
	}
	bad["no modifiers"] = set(set(b, modAt, 0), modAt+1, 0)
	bad["33 modifiers"] = set(b, modAt+1, 33)
	bad["index at the count"] = set(b, modAt, b[modAt+1])
	nine := *r.cert
	nine.CollisionCount = 9
	if _, err := nine.MarshalBinary(); !errors.Is(err, bca.ErrParams) {
		t.Errorf("a collision count of 9 written: %v", err)
	}
	big := *r.cert
	big.Tx = make([]byte, bca.DefaultMaxTxBytes+1)
	if _, err := big.MarshalBinary(); !errors.Is(err, bca.ErrParams) {
		t.Errorf("a transaction over the bound written: %v", err)
	}
	// A proof over 64 KiB: one level of 2,000 hashes.
	wide := *r.cert
	level := make([]*transaction.PathElement, 2000)
	for i := range level {
		h := chainhash.Hash{byte(i), byte(i >> 8)}
		level[i] = &transaction.PathElement{Offset: uint64(i), Hash: &h} //nolint:gosec // i is small
	}
	wide.TxProof = transaction.NewMerklePath(r.cert.TxProof.BlockHeight, [][]*transaction.PathElement{level})
	if _, err := wide.MarshalBinary(); !errors.Is(err, bca.ErrParams) {
		t.Errorf("a proof over the bound written: %v", err)
	}
	for name, v := range bad {
		if _, err := bca.ParseCert(v, 0); !errors.Is(err, bca.ErrEncoding) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := bca.ParseCert(b, len(r.cert.Tx)-1); !errors.Is(err, bca.ErrEncoding) {
		t.Errorf("a transaction over the bound: %v", err)
	}
}

func set(b []byte, i int, v byte) []byte {
	c := append([]byte(nil), b...)
	c[i] = v
	return c
}

func TestPrefix(t *testing.T) {
	var id [32]byte
	for i := range id {
		id[i] = byte(0xa0 + i)
	}
	p, err := bca.PrefixV1.Network(id)
	if err != nil || p != netip.MustParsePrefix("fda0:a1a2:a3a4::/48") {
		t.Fatalf("version 1: %v, %v", p, err)
	}
	s, err := bca.Subnet(p, 0xbeef)
	if err != nil || s != [8]byte{0xfd, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xbe, 0xef} {
		t.Fatalf("subnet: %x, %v", s, err)
	}
	if _, err := bca.Subnet(p, 0x10000); !errors.Is(err, bca.ErrParams) {
		t.Fatalf("a subnet past 16 bits: %v", err)
	}
	if s, err := bca.Subnet(netip.MustParsePrefix("2001:db8:0:1::/64"), 0); err != nil || s != prefix {
		t.Fatalf("a /64's one subnet: %x, %v", s, err)
	}
	odd := bca.PrefixRule{Version: 9, Root: netip.MustParsePrefix("2001:20::/28"), NetworkBits: 20}
	if q, err := odd.Network(id); err != nil || q != netip.MustParsePrefix("2001:2a:a1a::/48") {
		t.Fatalf("another root: %v, %v", q, err)
	}
	for _, r := range []bca.PrefixRule{
		{Root: netip.MustParsePrefix("10.0.0.0/8"), NetworkBits: 8},
		{Root: netip.MustParsePrefix("fd00::/8"), NetworkBits: 57},
		{Root: netip.MustParsePrefix("fd01::/8"), NetworkBits: 40},
		{Root: netip.MustParsePrefix("fd00::/8"), NetworkBits: 0},
	} {
		if _, err := r.Network(id); !errors.Is(err, bca.ErrParams) {
			t.Errorf("%v: %v", r, err)
		}
	}
}

// FromClient reads headers from a header daemon and they hash as served.
func TestFromClient(t *testing.T) {
	c := testchain.New(200)
	srv := httptest.NewServer(c)
	defer srv.Close()
	hc := headers.New("chaintracks:" + srv.URL + "/chaintracks/v2")
	hc.Network = headers.Regtest
	ctx := context.Background()
	src := bca.FromClient(hc)
	for _, h := range []uint32{1, 200} {
		got, err := src.Header(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := hc.HeaderAt(ctx, h)
		if got.Hash() != want.Hash {
			t.Fatalf("height %d: %s, want %s", h, got.Hash(), want.Hash)
		}
	}
	if _, err := src.Header(ctx, 999); err == nil {
		t.Fatal("a height the daemon does not hold")
	}
	if _, err := bca.FromStore(headerwork.NewStore()).Header(ctx, 1); !errors.Is(err, bca.ErrNoHeader) {
		t.Fatalf("an empty store: %v", err)
	}
}

func otherKey() *ec.PrivateKey {
	k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{7}, 32))
	return k
}

// highS is sig with S replaced by N - S, in DER: the same signature's other
// form, which verifies as ECDSA and is not canonical.
func highS(t *testing.T, sig []byte) []byte {
	t.Helper()
	p, err := ec.ParseDERSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	n := ec.S256().Params().N
	s := new(big.Int).Sub(n, p.S)
	der := func(v *big.Int) []byte {
		b := v.Bytes()
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return append([]byte{0x02, byte(len(b))}, b...)
	}
	body := append(der(p.R), der(s)...)
	return append([]byte{0x30, byte(len(body))}, body...)
}
