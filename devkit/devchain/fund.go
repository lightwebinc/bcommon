package devchain

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/bcommon/walletfund"
)

// DefaultFundSats is what fund pays when -sats is not given.
const DefaultFundSats = 100_000_000

// fundOriginator is the name fund gives the wallet.
const fundOriginator = "devchain"

const fundUsage = `usage: devchain fund [-chain URL] [-sats N] -wallet URL

Pays a BRC-100 wallet coin of a running devchain: mines a block reward to a
key made for this one payment, matures it, pays N sat of it to the wallet's
identity key by BRC-29, and hands the wallet the mined payment, with its
proof, by internalizeAction. The rest of the reward is left as the fee. The
wallet then holds an output the chain has mined, as it would hold a payment
from anyone. Every call goes through the chain's RPC, so a -journal replays
it. Nothing here is money.

`

// Funded is a payment fund made: its txid, the height that mined it, and
// what it paid.
type Funded struct {
	Txid     string
	Height   uint32
	Satoshis uint64
	// Identity is the wallet's identity key the payment was derived for.
	Identity string
}

func fundMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fund", flag.ContinueOnError)
	fs.SetOutput(stderr)
	chainURL := fs.String("chain", "http://127.0.0.1:8080", "the devchain's base URL")
	walletURL := fs.String("wallet", "", "the wallet: http://127.0.0.1:3301 (the wire) or json+http://127.0.0.1:3321 (a desktop wallet's JSON interface)")
	sats := fs.Uint64("sats", DefaultFundSats, "satoshis to pay the wallet")
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, fundUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *walletURL == "" || fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "devchain fund: -wallet is required, and nothing else")
		return 2
	}
	w, err := jsonwallet.Open(fundOriginator, *walletURL, 2*time.Minute)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "devchain fund: %v\n", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	f, err := Fund(ctx, *chainURL, w, *sats)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "devchain fund: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "paid %d sat to the wallet of %s in %s, mined at height %d; the wallet took it\n",
		f.Satoshis, f.Identity, f.Txid, f.Height)
	return 0
}

// Fund pays sats of the devchain at chainURL to w (see `devchain fund`)
// and returns the payment once w has taken it.
func Fund(ctx context.Context, chainURL string, w wallet.Interface, sats uint64) (*Funded, error) {
	if sats == 0 || sats >= testchain.CoinbaseValue {
		return nil, fmt.Errorf("-sats %d: from 1 to %d", sats, testchain.CoinbaseValue-1)
	}
	base := strings.TrimRight(chainURL, "/")
	identity, err := walletfund.Identity(ctx, w, fundOriginator)
	if err != nil {
		return nil, err
	}
	idPub, err := ec.PublicKeyFromString(identity)
	if err != nil {
		return nil, fmt.Errorf("the wallet's identity key: %w", err)
	}

	// A key for this one payment: it holds the block reward only until the
	// payment spends it.
	key, err := ec.NewPrivateKey()
	if err != nil {
		return nil, err
	}
	addr, err := script.NewAddressFromPublicKey(key.PubKey(), false)
	if err != nil {
		return nil, err
	}
	var hashes []string
	if err := chainRPC(ctx, base, "generatetoaddress", []any{testchain.Maturity, addr.AddressString}, &hashes); err != nil {
		return nil, err
	}
	if len(hashes) == 0 {
		return nil, errors.New("generatetoaddress mined no block")
	}
	var blk struct {
		Coinbase struct {
			Txid string `json:"txid"`
		} `json:"coinbase_tx"`
	}
	if err := chainGet(ctx, base+"/api/v1/block/"+url.PathEscape(hashes[0])+"/json", &blk); err != nil {
		return nil, err
	}
	reward, err := p2pkh.Lock(addr)
	if err != nil {
		return nil, err
	}

	// BRC-29: the output pays a key derived from the wallet's identity
	// under a prefix and suffix made for it, which the wallet derives too.
	prefix, suffix := token(), token()
	pub, err := wallet.NewKeyDeriver(key).DerivePublicKey(bwallet.PaymentProtocol, bwallet.PaymentKeyID(prefix, suffix),
		wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: idPub}, false)
	if err != nil {
		return nil, err
	}
	payAddr, err := script.NewAddressFromPublicKey(pub, false)
	if err != nil {
		return nil, err
	}
	pay, err := p2pkh.Lock(payAddr)
	if err != nil {
		return nil, err
	}
	tx := transaction.NewTransaction()
	unlock, err := p2pkh.Unlock(key, nil)
	if err != nil {
		return nil, err
	}
	if err := tx.AddInputFrom(blk.Coinbase.Txid, 0, reward.String(), testchain.CoinbaseValue, unlock); err != nil {
		return nil, err
	}
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: sats, LockingScript: pay})
	if err := tx.Sign(); err != nil {
		return nil, err
	}
	var txid string
	if err := chainRPC(ctx, base, "sendrawtransaction", []any{tx.Hex()}, &txid); err != nil {
		return nil, err
	}

	// The chain mines what it takes at once; its broadcaster answers the
	// proof.
	var st struct {
		Status     string `json:"txStatus"`
		Height     uint32 `json:"blockHeight"`
		MerklePath string `json:"merklePath"`
	}
	if err := chainGet(ctx, base+"/arcade/tx/"+txid, &st); err != nil {
		return nil, err
	}
	if st.Status != "MINED" {
		return nil, fmt.Errorf("%s is %s, not mined", txid, st.Status)
	}
	bump, err := hex.DecodeString(st.MerklePath)
	if err != nil {
		return nil, fmt.Errorf("the proof of %s: %w", txid, err)
	}
	if tx.MerklePath, err = guard.ParseBUMP(bump, guard.DefaultBound); err != nil {
		return nil, fmt.Errorf("the proof of %s: %w", txid, err)
	}
	beef, err := tx.AtomicBEEF(false)
	if err != nil {
		return nil, err
	}
	if err := walletfund.Remit(ctx, w, fundOriginator, beef, 0, prefix, suffix, hex.EncodeToString(key.PubKey().Compressed()), "Coin from a devchain"); err != nil {
		return nil, err
	}
	return &Funded{Txid: txid, Height: st.Height, Satoshis: sats, Identity: identity}, nil
}

// token is a BRC-29 derivation part: eight random bytes in padded base64,
// as a wallet re-encodes it.
func token() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return base64.StdEncoding.EncodeToString(b[:])
}

var fundClient = &http.Client{Timeout: 30 * time.Second}

// chainRPC calls method on the chain's JSON-RPC and reads its result into out.
func chainRPC(ctx context.Context, base, method string, params []any, out any) error {
	body, err := json.Marshal(map[string]any{"id": 1, "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/rpc", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := fundClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	var r struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return fmt.Errorf("%s: status %d: %w", method, resp.StatusCode, err)
	}
	if r.Error != nil {
		return fmt.Errorf("%s: %s", method, r.Error.Message)
	}
	return json.Unmarshal(r.Result, out)
}

// chainGet reads a JSON answer of the chain into out.
func chainGet(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := fundClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}
