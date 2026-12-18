// Package principal is a wallet's organization of one in borg: the
// principal's root key and hall, its device key, the organization it
// belongs to, and the sealed index of the units it publishes (1bsv-ops
// docs/apps/borg/identity-root-design.md, sections 9 and 10).
//
// Ensure derives the root key and the hall and returns: an application
// never waits on a block or a host to start. Finding, minting, joining and
// closing chains happen in the background, through a Chain, which borg's
// client provides; this package holds the rules, the application home's
// state and the local queue, and nothing of borg's record bytes.
//
// The hall derivation and the labels are frozen (docs/principal.md).
package principal

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/contextkey"
)

// HallProtocol is the HMAC a principal's hall suffix is derived from, key
// id the principal's name, counterparty self. Frozen.
var HallProtocol = wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "borg principal hall"}

// HallMessage is the data of the first HMAC. Frozen with B5.
const HallMessage = "borg principal hall v2\n"

// HallName is the hall's name part: a derived hall is "org_<suffix>".
const HallName = "org"

// SuffixLen is the number of letters in a hall suffix.
const SuffixLen = 10

// DefaultName is the principal's name when the application names none.
const DefaultName = "default"

// skipFrom is the first byte value the suffix mapping skips: 234 = 9 * 26,
// so the bytes it keeps map to the 26 letters evenly.
const skipFrom = 234

// maxRounds bounds the HMAC chain. Each round keeps a byte with chance
// 234/256; ten letters not taken from 32 rounds of 32 bytes would mean the
// wallet's HMAC is not one.
const maxRounds = 32

// ErrName is a principal name that is not one label segment.
var ErrName = errors.New("principal: not a principal name")

// HMACer is what the hall needs of a wallet. Every BRC-100 wallet is one.
type HMACer = contextkey.Wallet

// CheckName holds a name to the label segment grammar.
func CheckName(name string) error {
	if strings.Contains(name, "/") {
		return fmt.Errorf("%w: %q is more than one segment", ErrName, name)
	}
	if _, err := contextkey.BorgPrincipal(name); err != nil {
		return fmt.Errorf("%w: %v", ErrName, err)
	}
	return nil
}

// Suffix maps HMAC output to the hall suffix: each byte in order, bytes 234
// to 255 skipped, becomes 'a' + (byte mod 26) until SuffixLen letters are
// taken. next is asked for more bytes when a block runs short; it is given
// the block just used.
func Suffix(first []byte, next func(prev []byte) ([]byte, error)) (string, error) {
	out := make([]byte, 0, SuffixLen)
	block := first
	for round := 0; ; round++ {
		for _, b := range block {
			if b >= skipFrom {
				continue
			}
			out = append(out, 'a'+b%26)
			if len(out) == SuffixLen {
				return string(out), nil
			}
		}
		if round+1 >= maxRounds || next == nil {
			return "", errors.New("principal: the HMAC chain gave too few letters")
		}
		var err error
		if block, err = next(block); err != nil {
			return "", err
		}
	}
}

// Hall derives the principal's hall, "org_<suffix>", from w: the first HMAC
// is over HallMessage; each further one, needed only when a block of 32
// bytes runs short, is over the block before it, under the same protocol,
// key id and counterparty.
func Hall(ctx context.Context, w HMACer, originator, name string) (string, error) {
	if w == nil {
		return "", errors.New("principal: no wallet")
	}
	if err := CheckName(name); err != nil {
		return "", err
	}
	mac := func(data []byte) ([]byte, error) {
		res, err := w.CreateHMAC(ctx, wallet.CreateHMACArgs{
			EncryptionArgs: wallet.EncryptionArgs{ProtocolID: HallProtocol, KeyID: name,
				Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeSelf}},
			Data: data,
		}, originator)
		if err != nil {
			return nil, fmt.Errorf("principal: the hall HMAC: %w", err)
		}
		if res == nil {
			return nil, errors.New("principal: the wallet answered no HMAC")
		}
		return append([]byte(nil), res.HMAC[:]...), nil
	}
	first, err := mac([]byte(HallMessage))
	if err != nil {
		return "", err
	}
	s, err := Suffix(first, mac)
	if err != nil {
		return "", err
	}
	return HallName + "_" + s, nil
}
