package bca

import (
	"fmt"
	"net/netip"
)

// PrefixRule derives a network's inner prefix from its topic's TopicID: the
// root's bits, then the TopicID's first NetworkBits bits.
type PrefixRule struct {
	Version     uint8
	Root        netip.Prefix
	NetworkBits int
}

// PrefixV1 is derivation version 1: fd00::/8 and 40 bits, a /48 (RFC 4193's
// unique local layout, with the TopicID as its Global ID).
var PrefixV1 = PrefixRule{Version: 1, Root: netip.MustParsePrefix("fd00::/8"), NetworkBits: 40}

func (r PrefixRule) check() error {
	if !r.Root.IsValid() || !r.Root.Addr().Is6() || r.Root.Addr().Is4In6() || r.Root.Masked() != r.Root {
		return fmt.Errorf("%w: root %v is not a masked IPv6 prefix", ErrParams, r.Root)
	}
	if r.NetworkBits < 1 || r.NetworkBits > 256 || r.Root.Bits()+r.NetworkBits > 64 {
		return fmt.Errorf("%w: %d network bits under a /%d leave no /64", ErrParams, r.NetworkBits, r.Root.Bits())
	}
	return nil
}

// Network is the network prefix of topicID under r: a /(root bits +
// network bits).
func (r PrefixRule) Network(topicID [32]byte) (netip.Prefix, error) {
	if err := r.check(); err != nil {
		return netip.Prefix{}, err
	}
	a := r.Root.Addr().As16()
	at := r.Root.Bits()
	for i := 0; i < r.NetworkBits; i++ {
		if topicID[i/8]>>(7-i%8)&1 == 1 {
			a[(at+i)/8] |= 1 << (7 - (at+i)%8)
		}
	}
	return netip.PrefixFrom(netip.AddrFrom16(a), at+r.NetworkBits), nil
}

// Subnet is the /64 numbered id inside network, which must be IPv6, masked
// and no longer than /64; id must fit the bits between.
func Subnet(network netip.Prefix, id uint64) ([PrefixSize]byte, error) {
	var out [PrefixSize]byte
	if !network.IsValid() || !network.Addr().Is6() || network.Addr().Is4In6() || network.Masked() != network || network.Bits() > 64 {
		return out, fmt.Errorf("%w: %v is not a masked IPv6 prefix of /64 or shorter", ErrParams, network)
	}
	free := 64 - network.Bits()
	if free < 64 && id>>uint(free) != 0 {
		return out, fmt.Errorf("%w: subnet %d does not fit %d bits", ErrParams, id, free)
	}
	a := network.Addr().As16()
	for i := range PrefixSize {
		out[i] = a[i] | byte(id>>(8*(PrefixSize-1-i)))
	}
	return out, nil
}
