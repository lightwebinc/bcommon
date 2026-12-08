package headers

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/bsv-blockchain/go-sdk/chainhash"
)

// DefaultOriginator names the caller to a wallet when Client.Originator is
// empty. A wallet refuses a call that names no originator.
const DefaultOriginator = "bcommon"

// A wallet source is a BRC-100 wallet's HTTP interface: POST <base>/getHeight
// and POST <base>/getHeaderForHeight, JSON in and out, the caller named in
// the Originator header. The wallet answers the 80 bytes of a header and
// nothing else, so the hash is computed here and the header is held to its
// own target and the network's floor like any other source's.
//
// It is the source for a person whose wallet already follows a chain tracker:
// every program that uses the wallet then checks proofs against the headers
// the wallet does, and no second header service is configured.

// walletCall is one call of a wallet: the status, and the answer decoded
// into into when the status is 200.
func (c *Client) walletCall(ctx context.Context, call string, args, into any) (int, error) {
	body, err := json.Marshal(args)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.Base, "/")+"/"+call, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	originator := c.Originator
	if originator == "" {
		originator = DefaultOriginator
	}
	req.Header.Set("Originator", originator)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, err := readAtMost(resp.Body, maxBody)
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	if err := overBound(answer, maxBody); err != nil {
		return resp.StatusCode, err
	}
	if err := json.Unmarshal(answer, into); err != nil {
		return resp.StatusCode, fmt.Errorf("wallet answered %s with a body that is not JSON: %w", call, err)
	}
	return resp.StatusCode, nil
}

// walletHeight is the height the wallet reports.
func (c *Client) walletHeight(ctx context.Context) (uint32, error) {
	var answer struct {
		Height *uint32 `json:"height"`
	}
	status, err := c.walletCall(ctx, "getHeight", struct{}{}, &answer)
	if err != nil {
		return 0, err
	}
	if status != http.StatusOK || answer.Height == nil {
		return 0, fmt.Errorf("wallet: getHeight: status %d", status)
	}
	return *answer.Height, nil
}

// walletHeader is the header the wallet holds at height, or nil when the
// wallet's chain has not reached it.
//
// A wallet has one way to say no, an error, for a height it has not reached
// and for a fault alike. The two are told apart by asking its height: above
// it is "not yet", at or below it is the wallet failing.
func (c *Client) walletHeader(ctx context.Context, height uint32) (*header, error) {
	var answer struct {
		Header string `json:"header"`
	}
	status, err := c.walletCall(ctx, "getHeaderForHeight", struct {
		Height uint32 `json:"height"`
	}{height}, &answer)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		tip, terr := c.walletHeight(ctx)
		if terr == nil && height > tip {
			return nil, nil
		}
		return nil, fmt.Errorf("wallet: header at height %d: status %d", height, status)
	}
	raw, err := hex.DecodeString(answer.Header)
	if err != nil || len(raw) != 80 {
		return nil, fmt.Errorf("wallet: header at height %d: not 80 bytes of hex", height)
	}
	h := &header{
		Height:  height,
		Version: binary.LittleEndian.Uint32(raw[0:]),
		Time:    binary.LittleEndian.Uint32(raw[68:]),
		Bits:    binary.LittleEndian.Uint32(raw[72:]),
		Nonce:   binary.LittleEndian.Uint32(raw[76:]),
		Hash:    chainhash.DoubleHashH(raw),
	}
	copy(h.Prev[:], raw[4:36])
	copy(h.Root[:], raw[36:68])
	return h, nil
}
