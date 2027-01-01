package postage_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/goldentest"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/verify"
)

// hostVector is testdata/vectors/host-v1.json, written by tools/vectors
// from go-sdk's parts alone.
type hostVector struct {
	Host struct {
		SecurityLevel int    `json:"securityLevel"`
		Protocol      string `json:"protocol"`
		RecordKeyID   string `json:"recordKeyId"`
		StampTagHex   string `json:"stampTagHex"`
		SheetKeyIDHex string `json:"sheetKeyIdHex"`
		TopicHex      string `json:"topicHex"`
	} `json:"host"`
	Blocks []struct {
		Height  uint32 `json:"height"`
		RootHex string `json:"rootHex"`
	} `json:"blocks"`
	Tip   uint32 `json:"tip"`
	Cases []struct {
		Name     string       `json:"name"`
		Step     int          `json:"step"`
		Policy   vectorPolicy `json:"policy"`
		ProofHex string       `json:"proofHex"`
		Code     string       `json:"code"`
		Stamp    *vectorStamp `json:"stamp"`
	} `json:"cases"`
}

func readHostVector(t *testing.T) *hostVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "vectors", "host-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v hostVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 15 || len(v.Blocks) == 0 {
		t.Fatalf("the vector holds %d cases and %d blocks; a family is missing or renamed", len(v.Cases), len(v.Blocks))
	}
	return &v
}

// TestHostProfile holds the package's host identifiers to the generator's.
func TestHostProfile(t *testing.T) {
	v := readHostVector(t)
	p := postage.HostProfile()
	d := p.Carrier.Derivation
	if int(d.Protocol.SecurityLevel) != v.Host.SecurityLevel || d.Protocol.Protocol != v.Host.Protocol ||
		d.KeyID != v.Host.RecordKeyID || hex.EncodeToString(p.Carrier.FundingTag) != v.Host.StampTagHex {
		t.Fatalf("the host profile differs from the vector's: %+v", v.Host)
	}
	var kid [16]byte
	copy(kid[:], goldentest.Hex(t, v.Host.SheetKeyIDHex))
	f := postage.HostParams(kid).Funding
	if f == nil || f.KeyID != v.Host.SheetKeyIDHex || f.Counterparty != nil || f.Protocol != d.Protocol {
		t.Fatalf("HostParams: %+v", f)
	}
}

// TestHostVectors checks every case with the host profile under its policy,
// which names no door, and holds a refusal before step 8 to no question to
// the header source.
func TestHostVectors(t *testing.T) {
	v := readHostVector(t)
	pv := readPostageVector(t)
	door, _ := vectorDoor(t, pv)
	ctx := context.Background()
	for _, c := range v.Cases {
		tr := &countingTracker{Tracker: &goldentest.Tracker{Roots: map[uint32]string{}, Tip: v.Tip}}
		for _, b := range v.Blocks {
			tr.Roots[b.Height] = b.RootHex
		}
		if c.Policy.To {
			t.Fatalf("%s: a host case names a door", c.Name)
		}
		pol, seen := policyOf(t, c.Policy, door, pv.Originator)
		ver := &postage.Verifier{Headers: tr, Policy: pol}
		got, code, why := ver.Check(ctx, goldentest.Hex(t, c.ProofHex), postage.HostProfile())
		if string(code) != c.Code {
			t.Fatalf("%s: code %s (%s), want %s", c.Name, code, why, c.Code)
		}
		if c.Code != "VERIFIED" {
			if c.Step < 8 && tr.asked != 0 {
				t.Errorf("%s: refused at step %d after %d question(s) to the header source", c.Name, c.Step, tr.asked)
			}
			continue
		}
		checkStamp(t, got, c.Stamp, seen)
		h, err := postage.ParseHost(got.Payload)
		if err != nil || hex.EncodeToString(h.Topic[:]) != v.Host.TopicHex || !bytes.Equal(h.Identity[:], got.Minter[:]) {
			t.Fatalf("%s: payload %+v, %v", c.Name, h, err)
		}
	}
}

// TestProfilesAreExact: a caller that holds a carrier to one of the
// package's profiles with carrier.Validate alone applies the lock time and
// the sequence the postage check does, not the older rule.
func TestProfilesAreExact(t *testing.T) {
	for name, p := range map[string]postage.Profile{"host": postage.HostProfile(), "interest": postage.InterestProfile(), "owner": postage.OwnerProfile()} {
		if !p.Carrier.Exact || p.AtLeast {
			t.Errorf("the %s profile takes more than the one lock time", name)
		}
	}
	v, p := readHostVector(t), postage.HostProfile()
	_, tx, _, err := guard.ParseBEEF(goldentest.Hex(t, v.Cases[0].ProofHex), guard.DefaultBound)
	if err != nil {
		t.Fatal(err)
	}
	c, err := carrier.Decode(tx, p.Classify)
	if err != nil {
		t.Fatal(err)
	}
	id, err := p.IdentityOf(c.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(p.Carrier, id); err != nil {
		t.Fatalf("%s: %v", v.Cases[0].Name, err)
	}
	c.Tx.LockTime++
	if err := c.Validate(p.Carrier, id); !errors.Is(err, carrier.ErrMineable) {
		t.Fatalf("a later lock time: %v, want ErrMineable", err)
	}
}

// TestHostWithoutEnd: the format allows a NotAfter of 0, so the check and
// ParseHost take it. The hop refuses it (package door).
func TestHostWithoutEnd(t *testing.T) {
	v := readHostVector(t)
	c := v.Cases[0]
	tr := &goldentest.Tracker{Roots: map[uint32]string{}, Tip: v.Tip}
	for _, b := range v.Blocks {
		tr.Roots[b.Height] = b.RootHex
	}
	st, code, why := (&postage.Verifier{Headers: tr}).Check(context.Background(), goldentest.Hex(t, c.ProofHex), postage.HostProfile())
	if code != verify.Verified {
		t.Fatalf("%s: %s %s", c.Name, code, why)
	}
	if h, err := postage.ParseHost(st.Payload); err != nil || h.NotAfter != 0 {
		t.Fatalf("%s: NotAfter %d, %v; want 0", c.Name, h.NotAfter, err)
	}
}

// TestHostRoundTrip: Bytes and ParseHost agree, and a payload that is not a
// host payload is refused.
func TestHostRoundTrip(t *testing.T) {
	var h postage.Host
	h.Topic = chainhash.Hash{7}
	copy(h.Identity[:], goldentest.FixedKey().PubKey().Compressed())
	h.SheetKeyID[0], h.NotAfter = 9, 1234
	b := h.Bytes()
	if len(b) != postage.HostLen {
		t.Fatalf("%d bytes", len(b))
	}
	got, err := postage.ParseHost(b)
	if err != nil || got != h {
		t.Fatalf("%+v, %v", got, err)
	}
	if ok, err := postage.HostProfile().Classify(b); !ok || err != nil {
		t.Fatalf("classify: %v %v", ok, err)
	}
	for name, bad := range map[string][]byte{
		"short":         b[:len(b)-1],
		"other magic":   append([]byte("tir"), b[3:]...),
		"version 2":     append(append([]byte("tih"), 2), b[4:]...),
		"identity junk": append(bytes.Clone(b[:36]), append(bytes.Repeat([]byte{9}, 33), b[69:]...)...),
	} {
		if _, err := postage.ParseHost(bad); !errors.Is(err, postage.ErrHost) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
