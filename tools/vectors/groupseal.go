package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// groupSealDomain is the registry's HKDF info prefix for the group sealing
// envelope (tracker R138).
const groupSealDomain = "bcommon group seal v1"

type groupSealContext struct {
	Hall      string `json:"hall"`
	OriginHex string `json:"originHex"`
	GroupHex  string `json:"groupHex"`
	Epoch     uint32 `json:"epoch"`
}

type groupSealCase struct {
	Name string `json:"name"`
	// ReceivingPrivHex is the receiving key's private half d; ReceivingHex
	// its compressed public half R.
	ReceivingPrivHex string           `json:"receivingPrivHex"`
	ReceivingHex     string           `json:"receivingHex"`
	Context          groupSealContext `json:"context"`
	AADHex           string           `json:"aadHex"`
	PlaintextHex     string           `json:"plaintextHex"`
	// EphemeralHex is the ephemeral scalar.
	EphemeralHex string `json:"ephemeralHex"`
	// InfoHex, SaltHex and OKMHex are the HKDF inputs and its 44-byte
	// output (AES-256 key, then the 12-byte nonce).
	InfoHex     string `json:"infoHex"`
	SaltHex     string `json:"saltHex"`
	SharedXHex  string `json:"sharedXHex"`
	OKMHex      string `json:"okmHex"`
	EnvelopeHex string `json:"envelopeHex"`
}

type groupOpenCase struct {
	Name             string           `json:"name"`
	ReceivingPrivHex string           `json:"receivingPrivHex"`
	Context          groupSealContext `json:"context"`
	AADHex           string           `json:"aadHex"`
	EnvelopeHex      string           `json:"envelopeHex"`
	// Refusal is empty when it opens to PlaintextHex, else "not-for-you".
	Refusal      string `json:"refusal"`
	PlaintextHex string `json:"plaintextHex"`
}

type groupSealVector struct {
	Note   string          `json:"note"`
	Domain string          `json:"domain"`
	Seals  []groupSealCase `json:"seals"`
	Opens  []groupOpenCase `json:"opens"`
}

func gsScalar(b byte, fill byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = fill
	}
	k[31] = b
	return k
}

func gsInfo(c groupSealContext) []byte {
	origin, _ := hex.DecodeString(c.OriginHex)
	group, _ := hex.DecodeString(c.GroupHex)
	b := append([]byte(groupSealDomain), byte(len(c.Hall)))
	b = append(b, c.Hall...)
	b = append(b, origin...)
	b = append(b, group...)
	return binary.BigEndian.AppendUint32(b, c.Epoch)
}

// gsSeal is the reference: go-sdk's curve arithmetic and the standard
// library's HKDF and GCM, sharing no code with package groupseal.
func gsSeal(name string, dHex string, c groupSealContext, aad, pt, eph []byte) (groupSealCase, error) {
	dBytes, _ := hex.DecodeString(dHex)
	d, _ := ec.PrivateKeyFromBytes(dBytes)
	r := d.PubKey()
	curve := ec.S256()
	k := new(big.Int).SetBytes(eph)
	ex, _ := curve.ScalarBaseMult(k.FillBytes(make([]byte, 32)))
	exb := ex.FillBytes(make([]byte, 32))
	zx, _ := curve.ScalarMult(r.X, r.Y, k.FillBytes(make([]byte, 32)))
	ikm := zx.FillBytes(make([]byte, 32))
	salt := append(append([]byte{}, exb...), r.Compressed()...)
	info := gsInfo(c)
	okm, err := hkdf.Key(sha256.New, ikm, salt, string(info), 44)
	if err != nil {
		return groupSealCase{}, err
	}
	block, err := aes.NewCipher(okm[:32])
	if err != nil {
		return groupSealCase{}, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return groupSealCase{}, err
	}
	env := g.Seal(append([]byte{}, exb...), okm[32:], pt, aad)
	return groupSealCase{
		Name: name, ReceivingPrivHex: dHex, ReceivingHex: hex.EncodeToString(r.Compressed()), Context: c,
		AADHex: hex.EncodeToString(aad), PlaintextHex: hex.EncodeToString(pt),
		EphemeralHex: hex.EncodeToString(eph),
		InfoHex:      hex.EncodeToString(info), SaltHex: hex.EncodeToString(salt), SharedXHex: hex.EncodeToString(ikm),
		OKMHex: hex.EncodeToString(okm), EnvelopeHex: hex.EncodeToString(env),
	}, nil
}

func groupSealFamilies() ([]family, error) {
	origin := make([]byte, 36)
	for i := range origin {
		origin[i] = byte(0xa0 + i%16)
	}
	group := make([]byte, 16)
	for i := range group {
		group[i] = byte(0x10 + i)
	}
	ctx := groupSealContext{Hall: "acme", OriginHex: hex.EncodeToString(origin), GroupHex: hex.EncodeToString(group), Epoch: 7}
	dA := hex.EncodeToString(gsScalar(0x01, 0x11))
	dB := hex.EncodeToString(gsScalar(0x02, 0x22))
	contentKey := gsScalar(0x33, 0x5c)
	aad := []byte("beefcat stream 0123456789abcdef")

	v := groupSealVector{
		Note:   "Envelope = E || AES-256-GCM(key, nonce, plaintext, aad); E = x(e*G), lifted by the opener to either point; key||nonce = HKDF-SHA-256(ikm x(e*R), salt E || compressed(R), info domain || len(hall) || hall || origin || group || epoch BE32), 44 bytes",
		Domain: groupSealDomain,
	}
	var seals []groupSealCase
	add := func(name, d string, c groupSealContext, aad, pt, eph []byte) error {
		s, err := gsSeal(name, d, c, aad, pt, eph)
		if err != nil {
			return err
		}
		seals = append(seals, s)
		return nil
	}
	// Find an ephemeral scalar whose point has an odd y, so an opener lifting
	// the even-y point is exercised, and one whose point has an even y.
	var odd, even []byte
	for b := byte(1); odd == nil || even == nil; b++ {
		e := gsScalar(b, 0x77)
		_, y := ec.S256().ScalarBaseMult(e)
		if y.Bit(0) == 1 && odd == nil {
			odd = e
		}
		if y.Bit(0) == 0 && even == nil {
			even = e
		}
	}
	other := ctx
	other.Hall = "a-much-longer-hall-name"
	other.Epoch = 0xfffffffe
	for _, c := range []struct {
		name string
		d    string
		c    groupSealContext
		aad  []byte
		pt   []byte
		eph  []byte
	}{
		{"content key, ephemeral y even", dA, ctx, aad, contentKey, even},
		{"content key, ephemeral y odd", dA, ctx, aad, contentKey, odd},
		{"content key, no aad", dA, ctx, nil, contentKey, even},
		{"content key, another context", dB, other, aad, contentKey, even},
		{"one byte", dA, ctx, aad, []byte{0x42}, even},
		{"largest plaintext, 4096 bytes", dA, ctx, aad, bytes.Repeat([]byte{0x5a}, 4096), even},
	} {
		if err := add(c.name, c.d, c.c, c.aad, c.pt, c.eph); err != nil {
			return nil, err
		}
	}
	v.Seals = seals

	base := seals[0]
	over, err := gsSeal("", dA, ctx, aad, bytes.Repeat([]byte{0x5a}, 4097), even)
	if err != nil {
		return nil, err
	}
	env, _ := hex.DecodeString(base.EnvelopeHex)
	flip := func(i int) string {
		b := append([]byte{}, env...)
		b[i] ^= 0x01
		return hex.EncodeToString(b)
	}
	ctxWith := func(f func(*groupSealContext)) groupSealContext { c := ctx; f(&c); return c }
	notOnCurve := make([]byte, 32)
	for x := byte(0); ; x++ {
		notOnCurve[31] = x
		if _, err := ec.ParsePubKey(append([]byte{0x02}, notOnCurve...)); err != nil {
			break
		}
	}
	aboveP := append(append([]byte{}, ec.S256().Params().P.FillBytes(make([]byte, 32))...), env[32:]...)
	aboveP[31]++
	offCurveEnv := append(append([]byte{}, notOnCurve...), env[32:]...)
	for _, c := range []struct {
		name, d string
		c       groupSealContext
		aad     []byte
		env     string
		refusal string
	}{
		{"opens", dA, ctx, aad, base.EnvelopeHex, ""},
		{"ephemeral y odd opens", dA, ctx, aad, seals[1].EnvelopeHex, ""},
		{"another receiving key", dB, ctx, aad, base.EnvelopeHex, "not-for-you"},
		{"another hall", dA, ctxWith(func(c *groupSealContext) { c.Hall = "acmf" }), aad, base.EnvelopeHex, "not-for-you"},
		{"another origin", dA, ctxWith(func(c *groupSealContext) {
			o := append([]byte{}, origin...)
			o[35] ^= 1
			c.OriginHex = hex.EncodeToString(o)
		}), aad, base.EnvelopeHex, "not-for-you"},
		{"another group", dA, ctxWith(func(c *groupSealContext) {
			g := append([]byte{}, group...)
			g[0] ^= 1
			c.GroupHex = hex.EncodeToString(g)
		}), aad, base.EnvelopeHex, "not-for-you"},
		{"another epoch", dA, ctxWith(func(c *groupSealContext) { c.Epoch = 8 }), aad, base.EnvelopeHex, "not-for-you"},
		{"another aad", dA, ctx, []byte("beefcat stream 0123456789abcdee"), base.EnvelopeHex, "not-for-you"},
		{"ephemeral byte changed", dA, ctx, aad, flip(0), "not-for-you"},
		{"ciphertext byte changed", dA, ctx, aad, flip(40), "not-for-you"},
		{"tag byte changed", dA, ctx, aad, flip(79), "not-for-you"},
		{"79 bytes", dA, ctx, aad, base.EnvelopeHex[:158], "not-for-you"},
		{"48 bytes, empty plaintext", dA, ctx, aad, base.EnvelopeHex[:96], "not-for-you"},
		{"ephemeral x not on the curve", dA, ctx, aad, hex.EncodeToString(offCurveEnv), "not-for-you"},
		{"ephemeral x above the field prime", dA, ctx, aad, hex.EncodeToString(aboveP), "not-for-you"},
		{"4097-byte plaintext, over the bound", dA, ctx, aad, over.EnvelopeHex, "not-for-you"},
	} {
		oc := groupOpenCase{Name: c.name, ReceivingPrivHex: c.d, Context: c.c, AADHex: hex.EncodeToString(c.aad), EnvelopeHex: c.env, Refusal: c.refusal}
		if c.refusal == "" {
			oc.PlaintextHex = hex.EncodeToString(contentKey)
		}
		v.Opens = append(v.Opens, oc)
	}
	return []family{{"groupseal-v1.json", v}}, nil
}
