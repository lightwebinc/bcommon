package bca_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/bsv-blockchain/go-sdk/block"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bca"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/headerwork"
)

type bcaVector struct {
	Profile struct {
		SecurityLevel int    `json:"securityLevel"`
		Protocol      string `json:"protocol"`
		KeyID         string `json:"keyId"`
		TagHex        string `json:"tagHex"`
		MagicHex      string `json:"magicHex"`
	} `json:"profile"`
	RegistrantKey string `json:"registrantKeyHex"`
	Identity      string `json:"identityHex"`
	Originator    string `json:"originator"`
	ModifierRoot  string `json:"modifierRootHex"`
	PrefixHex     string `json:"prefixHex"`
	LockHex       string `json:"lockHex"`
	LabZeroBits   int    `json:"labZeroBits"`
	Blocks        []struct {
		Height    uint32 `json:"height"`
		HeaderHex string `json:"headerHex"`
	} `json:"blocks"`
	Cases []struct {
		Name    string `json:"name"`
		CertHex string `json:"certHex"`
		Address string `json:"address"`
		KeyHex  string `json:"keyHex"`
		Rule    string `json:"rule"`
		Want    string `json:"want"`
	} `json:"cases"`
	Decode []struct {
		Name    string `json:"name"`
		CertHex string `json:"certHex"`
	} `json:"decode"`
	Sec []struct {
		Bits uint32 `json:"bits"`
		Sec  uint8  `json:"sec"`
	} `json:"sec"`
	Work []struct {
		Name      string `json:"name"`
		HeaderHex string `json:"headerHex"`
		Sec       uint8  `json:"sec"`
		Rule      string `json:"rule"`
		Pass      bool   `json:"pass"`
	} `json:"work"`
	Prefixes []struct {
		Version     uint8  `json:"version"`
		Root        string `json:"root"`
		NetworkBits int    `json:"networkBits"`
		TopicHex    string `json:"topicHex"`
		Network     string `json:"network"`
		Subnets     []struct {
			ID        uint64 `json:"id"`
			PrefixHex string `json:"prefixHex"`
		} `json:"subnets"`
	} `json:"prefixes"`
}

var wantErr = map[string]error{
	"acceptance":     bca.ErrAcceptance,
	"prefix":         bca.ErrPrefix,
	"key":            bca.ErrKey,
	"malformed":      bca.ErrMalformed,
	"registration":   bca.ErrRegistration,
	"consent":        bca.ErrConsent,
	"tx-proof":       bca.ErrTxProof,
	"chain":          bca.ErrChain,
	"modifier-proof": bca.ErrModifierProof,
	"work":           bca.ErrWork,
	"mismatch":       bca.ErrMismatch,
}

func readVector(t *testing.T) *bcaVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "vectors", "bca-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v bcaVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 15 || len(v.Decode) < 7 || len(v.Blocks) == 0 || len(v.Prefixes) < 4 {
		t.Fatalf("the vector holds %d cases, %d encodings and %d blocks; a family is missing or renamed", len(v.Cases), len(v.Decode), len(v.Blocks))
	}
	return &v
}

func TestVectorProfile(t *testing.T) {
	v := readVector(t)
	d := bca.Derivation()
	if v.Profile.Protocol != bca.ProtocolName || v.Profile.KeyID != bca.RegistrationKeyID ||
		int(d.Protocol.SecurityLevel) != v.Profile.SecurityLevel ||
		v.Profile.TagHex != hex.EncodeToString(bca.Tag) || v.Profile.MagicHex != hex.EncodeToString(bca.Magic[:]) {
		t.Fatalf("the profile differs from the vector's: %+v", v.Profile)
	}
	// The lock this package writes for the vector's registrant is the
	// vector's, byte for byte.
	k, err := ec.PrivateKeyFromHex(v.RegistrantKey)
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k.PubKey().Compressed()) != v.Identity {
		t.Fatal("the registrant's key is not the vector's identity")
	}
	reg := bca.NewRegistration(k.PubKey(), [32]byte(goldentest.Hex(t, v.ModifierRoot)), [8]byte(goldentest.Hex(t, v.PrefixHex)))
	lock, err := reg.Lock(context.Background(), w, v.Originator)
	if err != nil {
		t.Fatal(err)
	}
	if lock.String() != v.LockHex {
		t.Fatalf("lock %s, want %s", lock.String(), v.LockHex)
	}
}

func TestVectorCases(t *testing.T) {
	v := readVector(t)
	store := headerwork.NewStore()
	for _, b := range v.Blocks {
		h, err := block.NewHeaderFromBytes(goldentest.Hex(t, b.HeaderHex))
		if err != nil {
			t.Fatal(err)
		}
		store.RegisterHeader(b.Height, h)
	}
	ctx := context.Background()
	for _, c := range v.Cases {
		cert, err := bca.ParseCert(goldentest.Hex(t, c.CertHex), 0)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		again, _ := cert.MarshalBinary()
		if !bytes.Equal(again, goldentest.Hex(t, c.CertHex)) {
			t.Fatalf("%s: the encoding does not round-trip", c.Name)
		}
		key, err := guard.ParsePubKeyHex(c.KeyHex)
		if err != nil {
			t.Fatal(err)
		}
		p := bca.Lab(bca.FromStore(store), v.LabZeroBits)
		if c.Rule == "mainnet" {
			p = bca.Mainnet(bca.FromStore(store))
		}
		err = bca.Verify(ctx, netip.MustParseAddr(c.Address), key, cert, p)
		if c.Want == "VERIFIED" {
			if err != nil {
				t.Errorf("%s: %v", c.Name, err)
			}
			continue
		}
		want, ok := wantErr[c.Want]
		if !ok {
			t.Fatalf("%s: unknown refusal %q", c.Name, c.Want)
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", c.Name, err, want)
		}
	}
	for _, c := range v.Decode {
		if _, err := bca.ParseCert(goldentest.Hex(t, c.CertHex), 0); !errors.Is(err, bca.ErrEncoding) {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
}

func TestVectorWork(t *testing.T) {
	v := readVector(t)
	for _, s := range v.Sec {
		if got, err := bca.Sec(s.Bits); err != nil || got != s.Sec {
			t.Errorf("bits %#08x: sec %d (%v), want %d", s.Bits, got, err, s.Sec)
		}
	}
	for _, w := range v.Work {
		p := bca.Params{Rule: bca.RuleMainnet}
		if w.Rule == "lab" {
			p = bca.Params{Rule: bca.RuleLab, LabZeroBits: v.LabZeroBits}
		}
		err := bca.CheckWork([bca.HeaderSize]byte(goldentest.Hex(t, w.HeaderHex)), w.Sec, p)
		if (err == nil) != w.Pass || (err != nil && !errors.Is(err, bca.ErrWork)) {
			t.Errorf("%s: %v, want pass %v", w.Name, err, w.Pass)
		}
	}
	for _, c := range v.Prefixes {
		r := bca.PrefixRule{Version: c.Version, Root: netip.MustParsePrefix(c.Root), NetworkBits: c.NetworkBits}
		n, err := r.Network([32]byte(goldentest.Hex(t, c.TopicHex)))
		if err != nil || n.String() != c.Network {
			t.Fatalf("version %d of %s: %v (%v), want %s", c.Version, c.TopicHex, n, err, c.Network)
		}
		for _, s := range c.Subnets {
			got, err := bca.Subnet(n, s.ID)
			if err != nil || hex.EncodeToString(got[:]) != s.PrefixHex {
				t.Errorf("%s subnet %d: %x (%v), want %s", n, s.ID, got, err, s.PrefixHex)
			}
		}
	}
	if bca.PrefixV1.Version != 1 || bca.PrefixV1.Root.String() != "fd00::/8" || bca.PrefixV1.NetworkBits != 40 {
		t.Fatalf("version 1 is %+v", bca.PrefixV1)
	}
}
