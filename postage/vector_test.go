package postage_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/verify"
)

// postageVector is testdata/vectors/postage-v1.json, written by
// tools/vectors from go-sdk's parts alone.
type postageVector struct {
	MinterIdentityHex string `json:"minterIdentityHex"`
	DoorKeyHex        string `json:"doorKeyHex"`
	DoorIdentityHex   string `json:"doorIdentityHex"`
	Originator        string `json:"originator"`
	Profile           struct {
		SecurityLevel int    `json:"securityLevel"`
		Protocol      string `json:"protocol"`
		RecordKeyID   string `json:"recordKeyId"`
		StampKeyID    string `json:"stampKeyId"`
		StampTagHex   string `json:"stampTagHex"`
	} `json:"profile"`
	Blocks []struct {
		Height  uint32 `json:"height"`
		RootHex string `json:"rootHex"`
	} `json:"blocks"`
	Tip   uint32 `json:"tip"`
	Cases []struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		Step    int    `json:"step"`
		AtLeast bool   `json:"atLeast"`
		Policy  struct {
			MinValue uint64 `json:"minValue"`
			MaxAge   uint32 `json:"maxAge"`
			MinConf  uint32 `json:"minConf"`
			To       bool   `json:"to"`
			Seen     *struct {
				Floor   uint32 `json:"floor"`
				Entries []struct {
					SheetTxid string `json:"sheetTxid"`
					Vout      uint32 `json:"vout"`
					Carrier   string `json:"carrier"`
				} `json:"entries"`
			} `json:"seen"`
			Spends *struct {
				Spender string `json:"spender"`
			} `json:"spends"`
		} `json:"policy"`
		ProofHex string `json:"proofHex"`
		Code     string `json:"code"`
		Profile  string `json:"profile"`
		Stamp    *struct {
			MinterHex  string `json:"minterHex"`
			SheetTxid  string `json:"sheetTxid"`
			Vout       uint32 `json:"vout"`
			Value      uint64 `json:"value"`
			Height     uint32 `json:"height"`
			PayloadHex string `json:"payloadHex"`
			MadeOut    bool   `json:"madeOut"`
			Carrier    string `json:"carrier"`
		} `json:"stamp"`
	} `json:"cases"`
	Sheets []struct {
		Name     string       `json:"name"`
		Profile  string       `json:"profile"`
		Policy   vectorPolicy `json:"policy"`
		ProofHex string       `json:"proofHex"`
		Code     string       `json:"code"`
		Stamps   []uint32     `json:"stamps"`
	} `json:"sheets"`
	OnSheets []struct {
		Name       string       `json:"name"`
		Profile    string       `json:"profile"`
		Sheet      string       `json:"sheet"`
		Policy     vectorPolicy `json:"policy"`
		CarrierHex string       `json:"carrierHex"`
		Code       string       `json:"code"`
		Stamp      *vectorStamp `json:"stamp"`
	} `json:"onSheets"`
	Claims []struct {
		Name       string `json:"name"`
		Profile    string `json:"profile"`
		CarrierHex string `json:"carrierHex"`
		Code       string `json:"code"`
		Claim      *struct {
			MinterHex  string `json:"minterHex"`
			SheetTxid  string `json:"sheetTxid"`
			Vout       uint32 `json:"vout"`
			Value      uint64 `json:"value"`
			LockHex    string `json:"lockHex"`
			PayloadHex string `json:"payloadHex"`
			Carrier    string `json:"carrier"`
		} `json:"claim"`
	} `json:"claims"`
	Interest struct {
		SecurityLevel int    `json:"securityLevel"`
		Protocol      string `json:"protocol"`
		RecordKeyID   string `json:"recordKeyId"`
		StampTagHex   string `json:"stampTagHex"`
		SheetKeyIDHex string `json:"sheetKeyIdHex"`
		TopicHex      string `json:"topicHex"`
	} `json:"interest"`
}

type vectorPolicy struct {
	MinValue uint64 `json:"minValue"`
	MaxAge   uint32 `json:"maxAge"`
	MinConf  uint32 `json:"minConf"`
	To       bool   `json:"to"`
	Seen     *struct {
		Floor   uint32 `json:"floor"`
		Entries []struct {
			SheetTxid string `json:"sheetTxid"`
			Vout      uint32 `json:"vout"`
			Carrier   string `json:"carrier"`
		} `json:"entries"`
	} `json:"seen"`
	Spends *struct {
		Spender string `json:"spender"`
	} `json:"spends"`
}

type vectorStamp struct {
	MinterHex  string `json:"minterHex"`
	SheetTxid  string `json:"sheetTxid"`
	Vout       uint32 `json:"vout"`
	Value      uint64 `json:"value"`
	Height     uint32 `json:"height"`
	PayloadHex string `json:"payloadHex"`
	MadeOut    bool   `json:"madeOut"`
	Carrier    string `json:"carrier"`
}

// policyOf is a vector policy as a door's, with its record of stamps used.
func policyOf(t *testing.T, pol vectorPolicy, door wallet.Interface, originator string) (postage.Policy, *memSeen) {
	t.Helper()
	p := postage.Policy{MinValue: pol.MinValue, MaxAge: pol.MaxAge, MinConf: pol.MinConf}
	if pol.To {
		p.To = postage.WalletBinder(door, originator)
	}
	var seen *memSeen
	if s := pol.Seen; s != nil {
		seen = &memSeen{floor: s.Floor, m: map[postage.Outpoint][32]byte{}}
		for _, e := range s.Entries {
			h, err := chainhash.NewHashFromHex(e.Carrier)
			if err != nil {
				t.Fatal(err)
			}
			seen.m[outpoint(t, e.SheetTxid, e.Vout)] = *h
		}
		p.Seen = seen
	}
	if s := pol.Spends; s != nil {
		p.Spends = oneSpend(s.Spender)
	}
	return p, seen
}

func checkStamp(t *testing.T, got *postage.Stamp, w *vectorStamp, seen *memSeen) {
	t.Helper()
	if got == nil || hex.EncodeToString(got.Minter[:]) != w.MinterHex || got.Outpoint.Txid.String() != w.SheetTxid ||
		got.Outpoint.Index != w.Vout || got.Value != w.Value || got.Height != w.Height || got.MadeOut != w.MadeOut ||
		!bytes.Equal(got.Payload, goldentest.Hex(t, w.PayloadHex)) || got.Carrier.String() != w.Carrier {
		t.Fatalf("stamp %+v, want %+v", got, w)
	}
	if seen != nil {
		if by, ok := seen.m[outpoint(t, w.SheetTxid, w.Vout)]; !ok || chainhash.Hash(by).String() != w.Carrier {
			t.Fatal("a stamp that passed was not recorded as used")
		}
	}
}

// profileOf is the vector's profile, or the topic interest profile of this
// package, which the generator built its cases from the description alone.
func profileOf(t *testing.T, v *postageVector, name string, atLeast bool) postage.Profile {
	t.Helper()
	if name == "interest" {
		return postage.InterestProfile()
	}
	return vectorProfile(t, v, atLeast)
}

func vectorDoor(t *testing.T, v *postageVector) (wallet.Interface, *goldentest.Tracker) {
	t.Helper()
	doorKey, err := ec.PrivateKeyFromHex(v.DoorKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	door, err := wallet.NewCompletedProtoWallet(doorKey)
	if err != nil {
		t.Fatal(err)
	}
	tr := &goldentest.Tracker{Roots: map[uint32]string{}, Tip: v.Tip}
	for _, b := range v.Blocks {
		tr.Roots[b.Height] = b.RootHex
	}
	return door, tr
}

// TestInterestProfile holds the package's topic interest identifiers to
// the ones the generator built with.
func TestInterestProfile(t *testing.T) {
	v := readPostageVector(t)
	i := v.Interest
	if postage.InterestProtocol.Protocol != i.Protocol || int(postage.InterestProtocol.SecurityLevel) != i.SecurityLevel ||
		postage.InterestRecordKeyID != i.RecordKeyID || hex.EncodeToString(postage.InterestTag) != i.StampTagHex {
		t.Fatalf("the package's topic interest identifiers differ from the vector's: %+v", i)
	}
	if len(v.Sheets) == 0 || len(v.OnSheets) == 0 {
		t.Fatal("the vector holds no sheet cases")
	}
}

func TestSheetVectors(t *testing.T) {
	v := readPostageVector(t)
	door, tr := vectorDoor(t, v)
	for _, c := range v.Sheets {
		t.Run(c.Name, func(t *testing.T) {
			pol, _ := policyOf(t, c.Policy, door, v.Originator)
			ver := &postage.Verifier{Headers: tr, Policy: pol}
			s, code, why := ver.AddSheet(context.Background(), goldentest.Hex(t, c.ProofHex), profileOf(t, v, c.Profile, false))
			if string(code) != c.Code {
				t.Fatalf("code %s (%s), want %s", code, why, c.Code)
			}
			if c.Code != "VERIFIED" {
				if s != nil {
					t.Fatal("a refused sheet was returned")
				}
				return
			}
			if got := s.Stamps(); len(got) != len(c.Stamps) || !bytes.Equal(u32s(got), u32s(c.Stamps)) {
				t.Fatalf("stamps %v, want %v", got, c.Stamps)
			}
		})
	}
}

func u32s(v []uint32) []byte {
	b := make([]byte, 0, 4*len(v))
	for _, x := range v {
		b = binary.BigEndian.AppendUint32(b, x)
	}
	return b
}

func TestOnSheetVectors(t *testing.T) {
	v := readPostageVector(t)
	door, tr := vectorDoor(t, v)
	ctx := context.Background()
	held := map[string]*postage.Sheet{}
	for _, c := range v.Sheets {
		if c.Code != "VERIFIED" || c.Policy.MinValue != 0 {
			continue
		}
		s, code, why := (&postage.Verifier{Headers: tr}).AddSheet(ctx, goldentest.Hex(t, c.ProofHex), profileOf(t, v, c.Profile, false))
		if code != "VERIFIED" {
			t.Fatalf("%s: %s (%s)", c.Name, code, why)
		}
		held[c.Name] = s
	}
	for _, c := range v.OnSheets {
		t.Run(c.Name, func(t *testing.T) {
			s := held[c.Sheet]
			if s == nil {
				t.Fatalf("no held sheet %q", c.Sheet)
			}
			raw := goldentest.Hex(t, c.CarrierHex)
			if id, _, err := postage.SheetOf(raw, 0); err != nil {
				t.Fatal(err)
			} else if c.Code != "REFUSED-DECODE" && id != s.ID() {
				t.Fatalf("SheetOf names %s, the case's sheet is %s", id, s.ID())
			}
			pol, seen := policyOf(t, c.Policy, door, v.Originator)
			asked := &countingTracker{Tracker: tr}
			got, code, why := (&postage.Verifier{Headers: asked, Policy: pol}).CheckOn(ctx, s, raw, profileOf(t, v, c.Profile, false))
			if string(code) != c.Code {
				t.Fatalf("code %s (%s), want %s", code, why, c.Code)
			}
			if asked.asked != 0 {
				t.Fatalf("CheckOn asked the header source %d question(s)", asked.asked)
			}
			if c.Stamp == nil {
				if got != nil {
					t.Fatal("a refused carrier returned a stamp")
				}
				return
			}
			checkStamp(t, got, c.Stamp, seen)
		})
	}
}

var errVersion = errors.New("sample: payload version is not 1")

// vectorProfile is the vector's profile, written here from its
// description: the payload is 0x01, the identity key, then a note, 35 to
// 80 bytes; a record whose payload is 34 bytes or more is the profile's.
func vectorProfile(t *testing.T, v *postageVector, atLeast bool) postage.Profile {
	t.Helper()
	proto := wallet.Protocol{SecurityLevel: wallet.SecurityLevel(v.Profile.SecurityLevel), Protocol: v.Profile.Protocol}
	return postage.Profile{
		Carrier: carrier.Params{
			Derivation: pushdrop.Derivation{Protocol: proto, KeyID: v.Profile.RecordKeyID},
			Funding:    &pushdrop.Derivation{Protocol: proto, KeyID: v.Profile.StampKeyID},
			FundingTag: goldentest.Hex(t, v.Profile.StampTagHex),
			ValidatePayload: func(p []byte) error {
				if len(p) < 35 || len(p) > 80 || p[0] != 0x01 {
					return errVersion
				}
				return nil
			},
		},
		Classify:   func(p []byte) (bool, error) { return len(p) >= 34, nil },
		IdentityOf: func(p []byte) ([]byte, error) { return p[1:34], nil },
		AtLeast:    atLeast,
	}
}

func readPostageVector(t *testing.T) *postageVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "vectors", "postage-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v postageVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 30 || len(v.Blocks) == 0 {
		t.Fatalf("the vector holds %d cases and %d blocks; a family is missing or renamed", len(v.Cases), len(v.Blocks))
	}
	if v.MinterIdentityHex != hex.EncodeToString(goldentest.FixedKey().PubKey().Compressed()) {
		t.Fatal("the vector's minter is not goldentest.FixedKey")
	}
	return &v
}

// memSeen is a record of stamps used, in memory.
type memSeen struct {
	floor uint32
	m     map[postage.Outpoint][32]byte
}

func (s *memSeen) Lookup(o postage.Outpoint) ([32]byte, bool) { c, ok := s.m[o]; return c, ok }
func (s *memSeen) Add(o postage.Outpoint, c [32]byte, _ uint32) error {
	s.m[o] = c
	return nil
}
func (s *memSeen) Sync() error   { return nil }
func (s *memSeen) Floor() uint32 { return s.floor }

type oneSpend string

func (s oneSpend) Spender(context.Context, string, uint32) (string, error) { return string(s), nil }

func outpoint(t *testing.T, txid string, vout uint32) postage.Outpoint {
	t.Helper()
	h, err := chainhash.NewHashFromHex(txid)
	if err != nil {
		t.Fatal(err)
	}
	var o postage.Outpoint
	copy(o[:32], h[:])
	binary.BigEndian.PutUint32(o[32:], vout)
	return o
}

func TestVectors(t *testing.T) {
	v := readPostageVector(t)
	ctx := context.Background()
	tracker := &goldentest.Tracker{Roots: map[uint32]string{}, Tip: v.Tip}
	for _, b := range v.Blocks {
		tracker.Roots[b.Height] = b.RootHex
	}
	doorKey, err := ec.PrivateKeyFromHex(v.DoorKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(doorKey.PubKey().Compressed()) != v.DoorIdentityHex {
		t.Fatal("the door key does not match its identity")
	}
	door, err := wallet.NewCompletedProtoWallet(doorKey)
	if err != nil {
		t.Fatal(err)
	}
	steps := map[int]bool{}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			steps[c.Step] = true
			ver := &postage.Verifier{Headers: tracker, Policy: postage.Policy{
				MinValue: c.Policy.MinValue, MaxAge: c.Policy.MaxAge, MinConf: c.Policy.MinConf}}
			if c.Policy.To {
				ver.Policy.To = postage.WalletBinder(door, v.Originator)
			}
			var seen *memSeen
			if s := c.Policy.Seen; s != nil {
				seen = &memSeen{floor: s.Floor, m: map[postage.Outpoint][32]byte{}}
				for _, e := range s.Entries {
					h, err := chainhash.NewHashFromHex(e.Carrier)
					if err != nil {
						t.Fatal(err)
					}
					seen.m[outpoint(t, e.SheetTxid, e.Vout)] = *h
				}
				ver.Policy.Seen = seen
			}
			if s := c.Policy.Spends; s != nil {
				ver.Policy.Spends = oneSpend(s.Spender)
			}
			got, code, why := ver.Check(ctx, goldentest.Hex(t, c.ProofHex), profileOf(t, v, c.Profile, c.AtLeast))
			if string(code) != c.Code {
				t.Fatalf("step %d: code %s (%s), want %s", c.Step, code, why, c.Code)
			}
			if c.Stamp == nil {
				if got != nil {
					t.Fatalf("a refused proof returned a stamp")
				}
				return
			}
			w := c.Stamp
			if got == nil || hex.EncodeToString(got.Minter[:]) != w.MinterHex || got.Outpoint.Txid.String() != w.SheetTxid ||
				got.Outpoint.Index != w.Vout || got.Value != w.Value || got.Height != w.Height || got.MadeOut != w.MadeOut ||
				!bytes.Equal(got.Payload, goldentest.Hex(t, w.PayloadHex)) || got.Carrier.String() != w.Carrier {
				t.Fatalf("stamp %+v, want %+v", got, w)
			}
			if seen != nil {
				if by, ok := seen.m[outpoint(t, w.SheetTxid, w.Vout)]; !ok || chainhash.Hash(by).String() != w.Carrier {
					t.Fatal("a stamp that passed was not recorded as used")
				}
			}
		})
	}
	for s := 0; s <= 10; s++ {
		if !steps[s] {
			t.Errorf("no case for step %d", s)
		}
	}
}

// countingTracker counts the questions a door asks its header source.
type countingTracker struct {
	*goldentest.Tracker
	asked int
}

func (c *countingTracker) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	c.asked++
	return c.Tracker.IsValidRootForHeight(ctx, root, height)
}

// TestRefusalsAskNothing: a proof refused at steps 1 to 7 costs the door
// arithmetic only, never a question to its header source.
func TestRefusalsAskNothing(t *testing.T) {
	v := readPostageVector(t)
	ctx := context.Background()
	door, err := ec.PrivateKeyFromHex(v.DoorKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	dw, err := wallet.NewCompletedProtoWallet(door)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	for _, c := range v.Cases {
		if c.Step < 1 || c.Step > 7 {
			continue
		}
		n++
		tr := &countingTracker{Tracker: &goldentest.Tracker{Roots: map[uint32]string{}, Tip: v.Tip}}
		for _, b := range v.Blocks {
			tr.Roots[b.Height] = b.RootHex
		}
		ver := &postage.Verifier{Headers: tr, Policy: postage.Policy{MinValue: c.Policy.MinValue}}
		if c.Policy.To {
			ver.Policy.To = postage.WalletBinder(dw, v.Originator)
		}
		if s := c.Policy.Seen; s != nil {
			seen := &memSeen{floor: s.Floor, m: map[postage.Outpoint][32]byte{}}
			for _, e := range s.Entries {
				h, err := chainhash.NewHashFromHex(e.Carrier)
				if err != nil {
					t.Fatal(err)
				}
				seen.m[outpoint(t, e.SheetTxid, e.Vout)] = *h
			}
			ver.Policy.Seen = seen
		}
		if _, code, _ := ver.Check(ctx, goldentest.Hex(t, c.ProofHex), profileOf(t, v, c.Profile, c.AtLeast)); string(code) != c.Code {
			t.Fatalf("%s: code %s, want %s", c.Name, code, c.Code)
		}
		if tr.asked != 0 {
			t.Errorf("%s: refused at step %d after %d question(s) to the header source", c.Name, c.Step, tr.asked)
		}
	}
	if n < 20 {
		t.Fatalf("only %d cases refused at steps 1 to 7", n)
	}
}

// TestCheckOnConcurrent: many carriers checked at once against one held
// sheet, each its own stamp, all pass, and the sheet is shared unharmed
// (run with -race).
func TestCheckOnConcurrent(t *testing.T) {
	v := readPostageVector(t)
	door, tr := vectorDoor(t, v)
	ctx := context.Background()
	var sheetHex, carrierHex string
	for _, c := range v.Sheets {
		if c.Name == "interest sheet" {
			sheetHex = c.ProofHex
		}
	}
	for _, c := range v.OnSheets {
		if c.Name == "interest: pass on a held sheet" {
			carrierHex = c.CarrierHex
		}
	}
	if sheetHex == "" || carrierHex == "" {
		t.Fatal("the vector has no interest sheet or carrier on it")
	}
	p := postage.InterestProfile()
	s, code, why := (&postage.Verifier{Headers: tr}).AddSheet(ctx, goldentest.Hex(t, sheetHex), p)
	if code != verify.Verified {
		t.Fatalf("AddSheet: %s (%s)", code, why)
	}
	ver := &postage.Verifier{Headers: tr, Policy: postage.Policy{MaxAge: 20, MinConf: 2, To: postage.WalletBinder(door, v.Originator)}}
	raw := goldentest.Hex(t, carrierHex)
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				if _, code, why := ver.CheckOn(ctx, s, raw, p); code != verify.Verified {
					errs <- string(code) + ": " + why
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}
