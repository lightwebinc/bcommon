package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/netip"

	"github.com/bsv-blockchain/go-sdk/block"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/pushdrop"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// The certified address family, built from the description in package
// bca's documentation alone: the registration is a signed PushDrop under
// [1, "certified address"] key id "registration", counterparty anyone, its
// fields "ca" 0x01, SHA-256 of the identity, the modifier root and the /64;
// Hash1 is the leftmost 64 bits of SHA-256(modifier || header || prefix ||
// collision count || tx); the interface id is Hash1 with sec in its three
// leftmost bits and u and g cleared; sec is floor(log2(difficulty)/16) to 7;
// the certificate is "cac" 0x01, the fixed fields, the transaction and its
// BUMP each after a minimal VarInt, and the modifier proof; the derived
// prefix is the root, then the TopicID's first bits.

const (
	bcaProtocol = "certified address"
	bcaKeyID    = "registration"
	bcaLabBits  = 8
	bcaRegBits  = 0x207fffff
)

var (
	bcaTag    = []byte{'c', 'a', 0x01}
	bcaMagic  = []byte{'c', 'a', 'c', 0x02}
	bcaPrefix = [8]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x2a}
)

type bcaVector struct {
	Description   string          `json:"description"`
	Profile       bcaProfile      `json:"profile"`
	RegistrantKey string          `json:"registrantKeyHex"`
	Identity      string          `json:"identityHex"`
	Originator    string          `json:"originator"`
	ModifierRoot  string          `json:"modifierRootHex"`
	PrefixHex     string          `json:"prefixHex"`
	LockHex       string          `json:"lockHex"`
	LabZeroBits   int             `json:"labZeroBits"`
	Blocks        []bcaBlock      `json:"blocks"`
	Cases         []bcaCase       `json:"cases"`
	Decode        []bcaDecode     `json:"decode"`
	Sec           []bcaSec        `json:"sec"`
	Work          []bcaWork       `json:"work"`
	Prefixes      []bcaPrefixCase `json:"prefixes"`
}

// bcaBlock is a header the checker's chain holds.
type bcaBlock struct {
	Height    uint32 `json:"height"`
	HeaderHex string `json:"headerHex"`
}

type bcaProfile struct {
	SecurityLevel int    `json:"securityLevel"`
	Protocol      string `json:"protocol"`
	KeyID         string `json:"keyId"`
	TagHex        string `json:"tagHex"`
	MagicHex      string `json:"magicHex"`
}

// bcaCase is one certificate checked for one address and key under one
// rule; Want is "VERIFIED" or the refusal's name.
type bcaCase struct {
	Name    string `json:"name"`
	CertHex string `json:"certHex"`
	Address string `json:"address"`
	KeyHex  string `json:"keyHex"`
	Rule    string `json:"rule"`
	Want    string `json:"want"`
}

type bcaDecode struct {
	Name    string `json:"name"`
	CertHex string `json:"certHex"`
}

type bcaSec struct {
	Bits uint32 `json:"bits"`
	Sec  int    `json:"sec"`
}

type bcaWork struct {
	Name      string `json:"name"`
	HeaderHex string `json:"headerHex"`
	Sec       int    `json:"sec"`
	Rule      string `json:"rule"`
	Pass      bool   `json:"pass"`
}

type bcaPrefixCase struct {
	Version     int         `json:"version"`
	Root        string      `json:"root"`
	NetworkBits int         `json:"networkBits"`
	TopicHex    string      `json:"topicHex"`
	Network     string      `json:"network"`
	Subnets     []bcaSubnet `json:"subnets"`
}

type bcaSubnet struct {
	ID        uint64 `json:"id"`
	PrefixHex string `json:"prefixHex"`
}

// bcaCert is the certificate's fields, encoded by bcaEncode.
type bcaCert struct {
	modifier []byte
	key      []byte
	prefix   [8]byte
	count    byte
	header   []byte
	tx       []byte
	bump     []byte
	index    int
	size     int
	path     []pathStep
	// sig is the acceptance: the registration key's signature over the
	// registration's outpoint.
	sig []byte
}

func varInt(n int) []byte {
	switch {
	case n < 0xfd:
		return []byte{byte(n)}
	case n <= 0xffff:
		return binary.LittleEndian.AppendUint16([]byte{0xfd}, uint16(n))
	default:
		return binary.LittleEndian.AppendUint32([]byte{0xfe}, uint32(n))
	}
}

func bcaEncode(c bcaCert) []byte {
	b := append([]byte(nil), bcaMagic...)
	b = append(b, c.modifier...)
	b = append(b, c.key...)
	b = append(b, c.prefix[:]...)
	b = append(b, c.count)
	b = append(b, c.header...)
	b = append(b, varInt(len(c.tx))...)
	b = append(b, c.tx...)
	b = append(b, varInt(len(c.bump))...)
	b = append(b, c.bump...)
	b = append(b, byte(c.index), byte(c.size), byte(len(c.path)))
	for _, s := range c.path {
		b = append(b, s.hash[:]...)
	}
	b = append(b, byte(len(c.sig)))
	return append(b, c.sig...)
}

// bcaSecOf is the largest k in 0 to 7 with target(difficulty 1) >= target
// x 2^(16k), the targets expanded here from the compact form.
func bcaSecOf(bits uint32) int {
	expand := func(c uint32) *big.Int {
		t := new(big.Int).SetUint64(uint64(c & 0x7fffff))
		e := int(c >> 24)
		if e <= 3 {
			return t.Rsh(t, uint(8*(3-e)))
		}
		return t.Lsh(t, uint(8*(e-3)))
	}
	one, t := expand(0x1d00ffff), expand(bits)
	sec := 0
	for k := 1; k <= 7; k++ {
		if one.Cmp(new(big.Int).Lsh(t, uint(16*k))) < 0 {
			break
		}
		sec = k
	}
	return sec
}

// bcaZeroBits counts the leading zero bits of a header's hash read as a
// number: from the last byte of the double SHA-256.
func bcaZeroBits(header []byte) int {
	a := sha256.Sum256(header)
	h := sha256.Sum256(a[:])
	n := 0
	for i := 31; i >= 0; i-- {
		if h[i] == 0 {
			n += 8
			continue
		}
		for m := byte(0x80); h[i]&m == 0; m >>= 1 {
			n++
		}
		break
	}
	return n
}

func bcaAddress(c bcaCert) netip.Addr {
	h := sha256.New()
	h.Write(c.modifier)
	h.Write(c.header)
	h.Write(c.prefix[:])
	h.Write([]byte{c.count})
	h.Write(c.tx)
	d := h.Sum(nil)
	bits := binary.LittleEndian.Uint32(c.header[72:76])
	var a [16]byte
	copy(a[:8], c.prefix[:])
	copy(a[8:], d[:8])
	a[8] = byte(bcaSecOf(bits))<<5 | a[8]&0x1c
	return netip.AddrFrom16(a)
}

// bcaChain mines transactions one block each, with a sibling, on headers
// ground to bcaLabBits.
type bcaChain struct {
	next   uint32
	blocks []bcaBlock
}

func (ch *bcaChain) mine(tx []byte) ([]byte, []byte, error) {
	ch.next++
	txid := chainhash.DoubleHashH(tx)
	sib := chainhash.Hash(bytes.Repeat([]byte{0x5a}, 32))
	yes := true
	mp := transaction.NewMerklePath(ch.next, [][]*transaction.PathElement{{
		{Offset: 0, Hash: &txid, Txid: &yes},
		{Offset: 1, Hash: &sib},
	}})
	// The root by hand: the block's two txids, concatenated in order.
	both := append(append([]byte(nil), txid[:]...), sib[:]...)
	root := chainhash.DoubleHashH(both)
	h := &block.Header{Version: 1, MerkleRoot: root, Timestamp: 1_700_000_000 + 600*ch.next, Bits: bcaRegBits}
	for bcaZeroBits(h.Bytes()) < bcaLabBits {
		h.Nonce++
	}
	if got, err := mp.ComputeRoot(&txid); err != nil || *got != root {
		return nil, nil, fmt.Errorf("bca: the BUMP does not reach the root: %v", err)
	}
	ch.blocks = append(ch.blocks, bcaBlock{Height: ch.next, HeaderHex: hex.EncodeToString(h.Bytes())})
	return h.Bytes(), mp.Bytes(), nil
}

// The one header of real work: difficulty 1, found once by a search of about
// 2^32 hashes and pinned here, so the mainnet rule is checked end to end on
// a synthetic chain. Another transaction in that block needs another search.
const (
	bcaWorkBits  = 0x1d00ffff
	bcaWorkNonce = 157427228
	bcaWorkTime  = 1_700_000_000
)

// mineWork is mine for the pinned difficulty-1 header.
func (ch *bcaChain) mineWork(tx []byte) ([]byte, []byte, error) {
	ch.next++
	txid := chainhash.DoubleHashH(tx)
	sib := chainhash.Hash(bytes.Repeat([]byte{0x5a}, 32))
	yes := true
	mp := transaction.NewMerklePath(ch.next, [][]*transaction.PathElement{{
		{Offset: 0, Hash: &txid, Txid: &yes},
		{Offset: 1, Hash: &sib},
	}})
	root := chainhash.DoubleHashH(append(append([]byte(nil), txid[:]...), sib[:]...))
	h := &block.Header{Version: 1, MerkleRoot: root, Timestamp: bcaWorkTime, Bits: bcaWorkBits, Nonce: bcaWorkNonce}
	if bcaZeroBits(h.Bytes()) < 32 {
		return nil, nil, fmt.Errorf("bca: the pinned nonce no longer gives a difficulty-1 header; search again from %x", h.Bytes())
	}
	ch.blocks = append(ch.blocks, bcaBlock{Height: ch.next, HeaderHex: hex.EncodeToString(h.Bytes())})
	return h.Bytes(), mp.Bytes(), nil
}

func bcaTx(outs ...*script.Script) []byte {
	tx := transaction.NewTransaction()
	src := chainhash.Hash(bytes.Repeat([]byte{0x21}, 32))
	tx.AddInput(&transaction.TransactionInput{SourceTXID: &src, UnlockingScript: &script.Script{}, SequenceNumber: 0xffffffff})
	for _, s := range outs {
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: s})
	}
	change, _ := script.NewFromHex("76a914" + "ffeeddccbbaa99887766554433221100ffeeddcc" + "88ac")
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 9000, LockingScript: change})
	return tx.Bytes()
}

func bcas() (*bcaVector, error) {
	ctx := context.Background()
	key := func(b byte) *ec.PrivateKey {
		k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{b}, 32))
		return k
	}
	reg, stranger := key(0x51), key(0x52)
	proto := wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: bcaProtocol}
	lockFor := func(k *ec.PrivateKey, fields [][]byte) (*script.Script, error) {
		w, err := wallet.NewCompletedProtoWallet(k)
		if err != nil {
			return nil, err
		}
		pd := &pushdrop.PushDrop{Wallet: w, Originator: originator}
		fresh := make([][]byte, len(fields))
		for i, f := range fields {
			fresh[i] = bytes.Clone(f)
		}
		return pd.Lock(ctx, fresh, proto, bcaKeyID, anyone(), true, true, pushdrop.LockBefore)
	}

	mods := make([][]byte, 5)
	for i := range mods {
		mods[i] = bytes.Repeat([]byte{byte(0x60 + i)}, 16)
	}
	root := mth(mods)
	idHash := sha256.Sum256(reg.PubKey().Compressed())
	fields := [][]byte{bcaTag, idHash[:], root[:], bcaPrefix[:]}
	good, err := lockFor(reg, fields)
	if err != nil {
		return nil, err
	}
	foreign, err := lockFor(stranger, fields)
	if err != nil {
		return nil, err
	}
	// Locked to the registrant's registration key, carrying a signature
	// that is not over these fields: the stranger's.
	fd := pushdrop.Decode(foreign)
	gd := pushdrop.Decode(good)
	if fd == nil || gd == nil {
		return nil, fmt.Errorf("bca: the locks do not decode")
	}
	badSig, err := lockWithSig(gd.LockingPublicKey, fields, fd.Fields[len(fd.Fields)-1])
	if err != nil {
		return nil, err
	}

	// accept is k's registration key's signature over an outpoint: "caa"
	// 0x01, the txid as hashed, the output index little-endian.
	accept := func(k *ec.PrivateKey, tx []byte, vout uint32) ([]byte, error) {
		w, err := wallet.NewCompletedProtoWallet(k)
		if err != nil {
			return nil, err
		}
		txid := chainhash.DoubleHashH(tx)
		msg := binary.LittleEndian.AppendUint32(append([]byte{'c', 'a', 'a', 0x01}, txid[:]...), vout)
		res, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{
			EncryptionArgs: wallet.EncryptionArgs{ProtocolID: proto, KeyID: bcaKeyID, Counterparty: anyone()},
			Data:           msg,
		}, originator)
		if err != nil {
			return nil, err
		}
		return res.Signature.Serialize(), nil
	}

	ch := &bcaChain{next: 400}
	cert := func(tx []byte, mod int, count byte) (bcaCert, error) {
		hdr, bump, err := ch.mine(tx)
		if err != nil {
			return bcaCert{}, err
		}
		path := auditPath(mod, mods)
		if err := verifyPath(mod, len(mods), mods[mod], path, root); err != nil {
			return bcaCert{}, err
		}
		// The registrant accepts output 0, where every case here that has a
		// registration puts it.
		sig, err := accept(reg, tx, 0)
		if err != nil {
			return bcaCert{}, err
		}
		return bcaCert{modifier: mods[mod], key: reg.PubKey().Compressed(), prefix: bcaPrefix, count: count,
			header: hdr, tx: tx, bump: bump, index: mod, size: len(mods), path: path, sig: sig}, nil
	}
	main, err := cert(bcaTx(good), 3, 0)
	if err != nil {
		return nil, err
	}
	second, err := cert(bcaTx(good), 0, 1)
	if err != nil {
		return nil, err
	}
	// The registrant's lock with its tag pushed by OP_PUSHDATA2, beside the
	// lock as written: a registration written another way, refused.
	gb := []byte(*good)
	at := bytes.Index(gb, append([]byte{3}, bcaTag...))
	pd2 := script.Script(append(append(append([]byte(nil), gb[:at]...), 0x4d, 3, 0), gb[at+1:]...))
	pd2C, err := cert(bcaTx(good, &pd2), 0, 0)
	if err != nil {
		return nil, err
	}
	// The identity hash one byte short, signed by the registrant.
	shortLock, err := lockFor(reg, [][]byte{bcaTag, idHash[:31], root[:], bcaPrefix[:]})
	if err != nil {
		return nil, err
	}
	shortC, _ := cert(bcaTx(shortLock), 0, 0)
	// Beside a good registration: tag-first outputs with a field too many
	// and a field too few, and the tag in the lock-after form. Each claims
	// the tag, so each is refused, not passed over.
	extra, err := lockFor(reg, append(append([][]byte(nil), fields...), []byte{1, 2}))
	if err != nil {
		return nil, err
	}
	extraC, _ := cert(bcaTx(good, extra), 0, 0)
	fewer, err := lockWithSig(gd.LockingPublicKey, fields[:3], bytes.Repeat([]byte{0x30}, 8))
	if err != nil {
		return nil, err
	}
	fewerC, _ := cert(bcaTx(good, fewer), 0, 0)
	after := &script.Script{}
	for _, f := range append(append([][]byte(nil), fields...), bytes.Repeat([]byte{0x30}, 8)) {
		if err := after.AppendPushData(f); err != nil {
			return nil, err
		}
	}
	if err := after.AppendOpcodes(script.Op2DROP, script.Op2DROP, script.OpDROP); err != nil {
		return nil, err
	}
	if err := after.AppendPushData(gd.LockingPublicKey.Compressed()); err != nil {
		return nil, err
	}
	if err := after.AppendOpcodes(script.OpCHECKSIG); err != nil {
		return nil, err
	}
	afterC, _ := cert(bcaTx(good, after), 0, 0)
	none, _ := cert(bcaTx(), 0, 0)
	twice, _ := cert(bcaTx(good, good), 0, 0)
	foreignC, _ := cert(bcaTx(foreign), 0, 0)
	badSigC, _ := cert(bcaTx(badSig), 0, 0)

	idHex := hex.EncodeToString(reg.PubKey().Compressed())
	strangerHex := hex.EncodeToString(stranger.PubKey().Compressed())
	add := func(cs *[]bcaCase, name string, c bcaCert, addr netip.Addr, keyHex, rule, want string) {
		*cs = append(*cs, bcaCase{Name: name, CertHex: hex.EncodeToString(bcaEncode(c)), Address: addr.String(), KeyHex: keyHex, Rule: rule, Want: want})
	}
	flip := func(a netip.Addr, i int, m byte) netip.Addr {
		b := a.As16()
		b[i] ^= m
		return netip.AddrFrom16(b)
	}
	var cases []bcaCase
	add(&cases, "a registration in a sheet's place", main, bcaAddress(main), idHex, "lab", "VERIFIED")
	add(&cases, "another modifier, collision count 1", second, bcaAddress(second), idHex, "lab", "VERIFIED")
	add(&cases, "u, g and sec set: bits Hash1 does not cover", main, flip(flip(bcaAddress(main), 8, 0x03), 8, 0xe0), idHex, "lab", "VERIFIED")
	add(&cases, "another prefix", main, flip(bcaAddress(main), 7, 0x01), idHex, "lab", "prefix")
	add(&cases, "another key", main, bcaAddress(main), strangerHex, "lab", "key")
	short := main
	short.tx = main.tx[:30]
	add(&cases, "a transaction that does not parse", short, bcaAddress(short), idHex, "lab", "malformed")
	add(&cases, "no registration", none, bcaAddress(none), idHex, "lab", "registration")
	add(&cases, "two registrations", twice, bcaAddress(twice), idHex, "lab", "registration")
	add(&cases, "locked to another wallet's registration key", foreignC, bcaAddress(foreignC), idHex, "lab", "consent")
	add(&cases, "a signature over other fields' key", badSigC, bcaAddress(badSigC), idHex, "lab", "consent")
	add(&cases, "a registration's tag pushed another way", pd2C, bcaAddress(pd2C), idHex, "lab", "registration")
	add(&cases, "a field one byte short", shortC, bcaAddress(shortC), idHex, "lab", "registration")
	add(&cases, "a tag-first output with a field too many", extraC, bcaAddress(extraC), idHex, "lab", "registration")
	add(&cases, "a tag-first output with a field too few", fewerC, bcaAddress(fewerC), idHex, "lab", "registration")
	add(&cases, "the tag in the lock-after form", afterC, bcaAddress(afterC), idHex, "lab", "registration")
	// The copy: the registrant's lock, byte for byte, in another
	// transaction (another lock time) with a block of its own. With the
	// registrant's acceptance it is the registrant's second registration;
	// without it, a stranger has only the first registration's acceptance,
	// its own key's, or none for this output.
	copyTx := bcaTx(good)
	copyTx[len(copyTx)-4]++
	copied, err := cert(copyTx, 3, 0)
	if err != nil {
		return nil, err
	}
	// The registration at output 1, accepted there: the output index is
	// signed little-endian.
	p2pkh, _ := script.NewFromHex("76a914" + "0102030405060708090a0b0c0d0e0f1011121314" + "88ac")
	atOne := bcaTx(p2pkh, good)
	second1, err := cert(atOne, 2, 0)
	if err != nil {
		return nil, err
	}
	if second1.sig, err = accept(reg, atOne, 1); err != nil {
		return nil, err
	}
	add(&cases, "a registration at output 1", second1, bcaAddress(second1), idHex, "lab", "VERIFIED")
	add(&cases, "the registrant's second registration of the same lock", copied, bcaAddress(copied), idHex, "lab", "VERIFIED")
	replayed := copied
	replayed.sig = main.sig
	add(&cases, "a copy of the lock, with the first registration's acceptance", replayed, bcaAddress(replayed), idHex, "lab", "acceptance")
	strangers := copied
	if strangers.sig, err = accept(stranger, copyTx, 0); err != nil {
		return nil, err
	}
	add(&cases, "a copy of the lock, accepted by a stranger's key", strangers, bcaAddress(strangers), idHex, "lab", "acceptance")
	elsewhere := copied
	if elsewhere.sig, err = accept(reg, copyTx, 1); err != nil {
		return nil, err
	}
	add(&cases, "an acceptance of another output", elsewhere, bcaAddress(elsewhere), idHex, "lab", "acceptance")
	add(&cases, "a zoned address", main, bcaAddress(main).WithZone("eth0"), idHex, "lab", "prefix")
	otherPfx := main
	otherPfx.prefix[7] ^= 1
	add(&cases, "the certificate and address in another prefix than the registration's", otherPfx, bcaAddress(otherPfx), idHex, "lab", "prefix")
	// The transaction's own txid on a path with another sibling: it climbs
	// to a root that is not the header's.
	{
		txid := chainhash.DoubleHashH(main.tx)
		sib := chainhash.Hash(bytes.Repeat([]byte{0x44}, 32))
		yes := true
		mp := transaction.NewMerklePath(ch.next-uint32(len(ch.blocks))+1, [][]*transaction.PathElement{{
			{Offset: 0, Hash: &txid, Txid: &yes},
			{Offset: 1, Hash: &sib},
		}})
		rootless := main
		rootless.bump = mp.Bytes()
		add(&cases, "a path to another root", rootless, bcaAddress(rootless), idHex, "lab", "tx-proof")
	}
	stolen := main
	stolen.bump = none.bump
	add(&cases, "the Merkle path of another transaction", stolen, bcaAddress(stolen), idHex, "lab", "tx-proof")
	// The real root under another header with the work the rule asks: the
	// header the chain check refuses.
	rg, _ := block.NewHeaderFromBytes(main.header)
	rg.Timestamp++
	for bcaZeroBits(rg.Bytes()) < bcaLabBits {
		rg.Nonce++
	}
	reground := main
	reground.header = rg.Bytes()
	add(&cases, "a reground header, with the address it gives", reground, bcaAddress(reground), idHex, "lab", "chain")
	notIn := main
	notIn.modifier = bytes.Repeat([]byte{0x7f}, 16)
	add(&cases, "a modifier outside the tree", notIn, bcaAddress(notIn), idHex, "lab", "modifier-proof")
	// The mainnet rule end to end, on the pinned difficulty-1 header: sec 0
	// asks 32 zero bits and has them; the same address claiming sec 1 asks
	// 48 and is refused, though the lab rule would take it.
	workTx := bcaTx(good)
	workTx[len(workTx)-4] += 2
	wh, wb, err := ch.mineWork(workTx)
	if err != nil {
		return nil, err
	}
	worked := main
	worked.header, worked.tx, worked.bump = wh, workTx, wb
	if worked.sig, err = accept(reg, workTx, 0); err != nil {
		return nil, err
	}
	add(&cases, "the mainnet rule on a difficulty-1 header, sec 0", worked, bcaAddress(worked), idHex, "mainnet", "VERIFIED")
	add(&cases, "the mainnet rule on a difficulty-1 header, the address claiming sec 1", worked, flip(bcaAddress(worked), 8, 0x20), idHex, "mainnet", "work")
	add(&cases, "the lab rule on the same header, the address claiming sec 1", worked, flip(bcaAddress(worked), 8, 0x20), idHex, "lab", "VERIFIED")
	add(&cases, "the mainnet rule on a lab header", main, bcaAddress(main), idHex, "mainnet", "work")
	add(&cases, "another interface id", main, flip(bcaAddress(main), 15, 0x01), idHex, "lab", "mismatch")
	add(&cases, "another hash bit in the first byte of the interface id", main, flip(bcaAddress(main), 8, 0x10), idHex, "lab", "mismatch")

	enc := bcaEncode(main)
	txAt := len(bcaMagic) + 16 + 33 + 8 + 1 + 80
	if len(main.tx) < 0xfd || enc[txAt] != 0xfd {
		return nil, fmt.Errorf("bca: the transaction is too short for the non-minimal case")
	}
	mutate := func(i int, v byte) string {
		c := bytes.Clone(enc)
		c[i] = v
		return hex.EncodeToString(c)
	}
	// sigTail is the acceptance and its length byte, the last field.
	sigTail := 1 + len(main.sig)
	nonMin := append(append(bytes.Clone(enc[:txAt]), 0xfe, enc[txAt+1], enc[txAt+2], 0, 0), enc[txAt+3:]...)
	decode := []bcaDecode{
		{"version 1", mutate(3, 0x01)},
		{"collision count 3", mutate(len(bcaMagic)+16+33+8, 3)},
		{"an identity that is not a key", mutate(len(bcaMagic)+16, 0x05)},
		{"a non-minimal transaction length", hex.EncodeToString(nonMin)},
		{"a byte after the last field", hex.EncodeToString(append(bytes.Clone(enc), 0))},
		{"one byte short", hex.EncodeToString(enc[:len(enc)-1])},
		{"modifier index past the count", mutate(len(enc)-sigTail-1-32*len(main.path)-2, byte(len(mods)))},
		{"six modifier proof steps", hex.EncodeToString(append(bytes.Clone(enc[:len(enc)-sigTail-32*len(main.path)-1]), append([]byte{6}, make([]byte, 32*6)...)...))},
		{"no acceptance", hex.EncodeToString(append(bytes.Clone(enc[:len(enc)-sigTail]), 0))},
		{"an acceptance cut short", hex.EncodeToString(append(append(bytes.Clone(enc[:len(enc)-sigTail]), byte(len(main.sig)-1)), main.sig[:len(main.sig)-1]...))},
		{"an acceptance with a high S", hex.EncodeToString(append(append(bytes.Clone(enc[:len(enc)-sigTail]), byte(len(bcaHighS(main.sig)))), bcaHighS(main.sig)...))},
	}
	// The proof's length as a non-minimal 0xfd VarInt, and the proof with
	// its block height written as one.
	proofAt := txAt + 3 + len(main.tx)
	pl := int(enc[proofAt])
	if pl >= 0xfd || enc[proofAt+1] != 0xfd {
		return nil, fmt.Errorf("bca: the proof is not shaped for the non-minimal cases")
	}
	proof := enc[proofAt+1 : proofAt+1+pl]
	tail := enc[proofAt+1+pl:]
	loose := append([]byte{0xfe, proof[1], proof[2], 0, 0}, proof[3:]...)
	decode = append(decode,
		bcaDecode{"a non-minimal 0xfd proof length", hex.EncodeToString(append(append(append(bytes.Clone(enc[:proofAt]), 0xfd, byte(pl), 0), proof...), tail...))},
		bcaDecode{"a proof whose height is a non-minimal VarInt", hex.EncodeToString(append(append(append(bytes.Clone(enc[:proofAt]), byte(len(loose))), loose...), tail...))},
	)

	var secs []bcaSec
	for _, b := range []uint32{0x207fffff, 0x1d00ffff, 0x1c00ffff, 0x1b00ffff, 0x1b00fffe, 0x1800ffff, 0x1a00ffff, 0x0300ffff} {
		secs = append(secs, bcaSec{Bits: b, Sec: bcaSecOf(b)})
	}
	genesis, _ := hex.DecodeString("0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c")
	gz := bcaZeroBits(genesis)
	work := []bcaWork{
		{"Bitcoin's genesis header, sec 0", hex.EncodeToString(genesis), 0, "mainnet", gz >= 32},
		{"Bitcoin's genesis header, sec 1", hex.EncodeToString(genesis), 1, "mainnet", gz >= 48},
		{"a lab header under the lab rule", hex.EncodeToString(main.header), 0, "lab", true},
		{"a lab header under the mainnet rule", hex.EncodeToString(main.header), 0, "mainnet", bcaZeroBits(main.header) >= 32},
	}

	var prefixes []bcaPrefixCase
	for _, name := range []string{"tm_pt_" + hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32)) + "_0", "tm_pt_" + hex.EncodeToString(bytes.Repeat([]byte{0x01}, 32)) + "_7"} {
		topic := sha256.Sum256([]byte(name))
		for _, r := range []struct {
			v    int
			root string
			bits int
		}{{1, "fd00::/8", 40}, {9, "2001:20::/28", 20}} {
			pc, err := bcaPrefixOf(r.v, r.root, r.bits, topic)
			if err != nil {
				return nil, err
			}
			prefixes = append(prefixes, pc)
		}
	}

	return &bcaVector{
		Description: "Certified addresses: a registration's lock, certificates checked against a chain of lab headers " +
			"(the lab rule of 8 zero bits, or the mainnet rule), encodings a reader refuses, sec from compact bits, " +
			"the work rule on Bitcoin's genesis header, and derived prefixes. Built from package bca's description alone.",
		Profile: bcaProfile{SecurityLevel: 1, Protocol: bcaProtocol, KeyID: bcaKeyID,
			TagHex: hex.EncodeToString(bcaTag), MagicHex: hex.EncodeToString(bcaMagic)},
		RegistrantKey: hex.EncodeToString(reg.Serialize()),
		Identity:      idHex,
		Originator:    originator,
		ModifierRoot:  hex.EncodeToString(root[:]),
		PrefixHex:     hex.EncodeToString(bcaPrefix[:]),
		LockHex:       good.String(),
		LabZeroBits:   bcaLabBits,
		Blocks:        ch.blocks,
		Cases:         cases,
		Decode:        decode,
		Sec:           secs,
		Work:          work,
		Prefixes:      prefixes,
	}, nil
}

// lockWithSig writes a lock-before PushDrop by hand: the key, OP_CHECKSIG,
// the fields and the signature as minimal pushes, then the drops.
func lockWithSig(k *ec.PublicKey, fields [][]byte, sig []byte) (*script.Script, error) {
	s := &script.Script{}
	if err := s.AppendPushData(k.Compressed()); err != nil {
		return nil, err
	}
	if err := s.AppendOpcodes(script.OpCHECKSIG); err != nil {
		return nil, err
	}
	all := append(append([][]byte(nil), fields...), sig)
	for _, f := range all {
		if err := s.AppendPushData(f); err != nil {
			return nil, err
		}
	}
	for n := len(all); n > 0; n -= 2 {
		op := script.OpDROP
		if n >= 2 {
			op = script.Op2DROP
		}
		if err := s.AppendOpcodes(op); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func bcaPrefixOf(v int, root string, bits int, topic [32]byte) (bcaPrefixCase, error) {
	p, err := netip.ParsePrefix(root)
	if err != nil {
		return bcaPrefixCase{}, err
	}
	// As a 128-bit number: the root, then the topic's bits shifted in.
	a := p.Addr().As16()
	n := new(big.Int).SetBytes(a[:])
	t := new(big.Int).SetBytes(topic[:])
	t.Rsh(t, uint(256-bits))
	t.Lsh(t, uint(128-p.Bits()-bits))
	n.Or(n, t)
	var out [16]byte
	n.FillBytes(out[:])
	nw := netip.PrefixFrom(netip.AddrFrom16(out), p.Bits()+bits)
	pc := bcaPrefixCase{Version: v, Root: root, NetworkBits: bits, TopicHex: hex.EncodeToString(topic[:]), Network: nw.String()}
	free := 64 - nw.Bits()
	for _, id := range []uint64{0, 1, uint64(1)<<free - 1} {
		s := new(big.Int).SetBytes(out[:8])
		s.Or(s, new(big.Int).SetUint64(id))
		var sb [8]byte
		s.FillBytes(sb[:])
		pc.Subnets = append(pc.Subnets, bcaSubnet{ID: id, PrefixHex: hex.EncodeToString(sb[:])})
	}
	return pc, nil
}

func bcaFamilies() ([]family, error) {
	v, err := bcas()
	if err != nil {
		return nil, err
	}
	return []family{{"bca-v1.json", v}}, nil
}

// bcaHighS is sig with its S replaced by N - S, in DER: the same signature's
// other form.
func bcaHighS(sig []byte) []byte {
	p, err := ec.ParseDERSignature(sig)
	if err != nil {
		panic(err)
	}
	s := new(big.Int).Sub(ec.S256().Params().N, p.S)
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
