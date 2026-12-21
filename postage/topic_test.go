package postage_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/postage"
)

// topicVector is testdata/vectors/topic-v1.json, written by tools/vectors
// from go-sdk's parts alone.
type topicVector struct {
	Owner struct {
		SecurityLevel int    `json:"securityLevel"`
		Protocol      string `json:"protocol"`
		RecordKeyID   string `json:"recordKeyId"`
		StampTagHex   string `json:"stampTagHex"`
	} `json:"owner"`
	Blocks []struct {
		Height  uint32 `json:"height"`
		RootHex string `json:"rootHex"`
	} `json:"blocks"`
	Tip   uint32 `json:"tip"`
	Names []struct {
		Name      string `json:"name"`
		Valid     bool   `json:"valid"`
		SheetTxid string `json:"sheetTxid"`
		N         uint32 `json:"n"`
		TopicHex  string `json:"topicHex"`
	} `json:"names"`
	Cases []struct {
		Name     string       `json:"name"`
		Step     int          `json:"step"`
		Policy   vectorPolicy `json:"policy"`
		WantHex  string       `json:"wantHex"`
		ProofHex string       `json:"proofHex"`
		Code     string       `json:"code"`
		Topic    *struct {
			Name      string `json:"name"`
			TopicHex  string `json:"topicHex"`
			SheetTxid string `json:"sheetTxid"`
			N         uint32 `json:"n"`
			Height    uint32 `json:"height"`
			OwnerHex  string `json:"ownerHex"`
			Carrier   string `json:"carrier"`
		} `json:"topic"`
	} `json:"cases"`
}

func readTopicVector(t *testing.T) *topicVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "vectors", "topic-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v topicVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 15 || len(v.Names) < 10 || len(v.Blocks) == 0 {
		t.Fatalf("the vector holds %d cases, %d names and %d blocks; a family is missing or renamed", len(v.Cases), len(v.Names), len(v.Blocks))
	}
	return &v
}

// TestOwnerProfile holds the package's ownership identifiers to the ones
// the generator built with.
func TestOwnerProfile(t *testing.T) {
	v := readTopicVector(t)
	p := postage.OwnerProfile()
	d := p.Carrier.Derivation
	if int(d.Protocol.SecurityLevel) != v.Owner.SecurityLevel || d.Protocol.Protocol != v.Owner.Protocol ||
		d.KeyID != v.Owner.RecordKeyID || hex.EncodeToString(p.Carrier.FundingTag) != v.Owner.StampTagHex {
		t.Fatalf("the ownership profile differs from the vector's: %+v", v.Owner)
	}
}

func TestTopicNames(t *testing.T) {
	v := readTopicVector(t)
	for _, c := range v.Names {
		sheet, n, err := postage.ParseTopicName(c.Name)
		if !c.Valid {
			if err == nil {
				t.Errorf("%q: taken, want refused", c.Name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", c.Name, err)
		}
		if sheet.String() != c.SheetTxid || n != c.N {
			t.Fatalf("%q: read %s %d", c.Name, sheet, n)
		}
		if got := postage.TopicName(sheet, n); got != c.Name {
			t.Fatalf("TopicName: %q, want %q", got, c.Name)
		}
		if id := postage.TopicID(sheet, n); hex.EncodeToString(id[:]) != c.TopicHex {
			t.Fatalf("%q: TopicID differs", c.Name)
		}
	}
}

// TestTopicVectors runs every ownership proof under its policy, which a
// check of ownership never asks, and holds a refusal before the last step
// to no question to the header source.
func TestTopicVectors(t *testing.T) {
	v := readTopicVector(t)
	pv := readPostageVector(t)
	door, _ := vectorDoor(t, pv)
	ctx := context.Background()
	for _, c := range v.Cases {
		tr := &countingTracker{Tracker: &goldentest.Tracker{Roots: map[uint32]string{}, Tip: v.Tip}}
		for _, b := range v.Blocks {
			tr.Roots[b.Height] = b.RootHex
		}
		pol, _ := policyOf(t, c.Policy, door, pv.Originator)
		ver := &postage.Verifier{Headers: tr, Policy: pol}
		var want *[32]byte
		if c.WantHex != "" {
			var w [32]byte
			copy(w[:], goldentest.Hex(t, c.WantHex))
			want = &w
		}
		got, code, why := ver.ProveTopic(ctx, goldentest.Hex(t, c.ProofHex), want)
		if string(code) != c.Code {
			t.Fatalf("%s: code %s (%s), want %s", c.Name, code, why, c.Code)
		}
		if c.Code != "VERIFIED" {
			if c.Step < 6 && tr.asked != 0 {
				t.Errorf("%s: refused at step %d after %d question(s) to the header source", c.Name, c.Step, tr.asked)
			}
			continue
		}
		w := c.Topic
		sheet, err := chainhash.NewHashFromHex(w.SheetTxid)
		if err != nil {
			t.Fatal(err)
		}
		if got.Name != w.Name || hex.EncodeToString(got.ID[:]) != w.TopicHex || got.Sheet != *sheet || got.N != w.N ||
			got.Height != w.Height || hex.EncodeToString(got.Owner[:]) != w.OwnerHex || got.Carrier.String() != w.Carrier {
			t.Fatalf("%s: got %+v, want %+v", c.Name, got, w)
		}
		if s, ok := pol.Seen.(*memSeen); ok && s != nil && len(s.m) != len(c.Policy.Seen.Entries) {
			t.Fatalf("%s: a check of ownership recorded a stamp as used", c.Name)
		}
	}
}

// TestOwnerRoundTrip: Bytes and ParseOwner agree, and a payload that is
// not an ownership payload is refused.
func TestOwnerRoundTrip(t *testing.T) {
	o := postage.Owner{Sheet: chainhash.Hash{1, 2, 3}, N: 9}
	copy(o.Identity[:], goldentest.FixedKey().PubKey().Compressed())
	b := o.Bytes()
	if len(b) != postage.OwnerLen {
		t.Fatalf("%d bytes", len(b))
	}
	if got, err := postage.ParseOwner(b); err != nil || got != o {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	bad := append([]byte(nil), b...)
	bad[40] = 0x07
	if _, err := postage.ParseOwner(bad); err == nil {
		t.Fatal("an identity that is not a key was taken")
	}
	if _, err := postage.ParseOwner(b[:len(b)-1]); err == nil {
		t.Fatal("a short payload was taken")
	}
}
