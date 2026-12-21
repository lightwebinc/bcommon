package door

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Modes a hop accepts or requires (Terms.Accepts, Terms.Requires).
const (
	ModeOpen    byte = 1 << 0 // no credential
	ModeSigned  byte = 1 << 1 // a signed message (BRC-223 signed mode)
	ModePostage byte = 1 << 2 // a stamp per topic beyond the free bound
	ModeChannel byte = 1 << 3 // a funded channel (reserved)
	FlagMadeOut byte = 1 << 0 // stamps must be made out to the door
	// FlagOwnedTopic: a bought topic must be the sender's own provable
	// topic, proven by an ObjectTopic before its first carrier.
	FlagOwnedTopic byte = 1 << 1
	TermsVersion   byte = 1
	// TermsLen is the length of a version 1 terms value.
	TermsLen = 1 + 33 + 1 + 1 + 1 + 8 + 4 + 4 + 4 + 2
)

// Terms is what a hop offers and asks of one sender: the value of BRC-223's
// terms extension (0x06) in an ACK, version 1.
//
//	Offset  Size  Field
//	     0     1  Version     1
//	     1    33  Door        the door's key, D
//	    34     1  Accepts     modes the hop accepts
//	    35     1  Requires    modes the hop requires
//	    36     1  Flags       bit 0: stamps made out to the door;
//	                          bit 1: a bought topic must be owned
//	    37     8  Floor       a stamp's least face value, satoshis
//	    45     4  Period      seconds one stamp holds a topic
//	    49     4  MaxAge      blocks a sheet may lie below the tip; 0 none
//	    53     4  MaxObject   the largest proof object, bytes
//	    57     2  LanePort    the channel lane's port; 0 none
//
// Every integer is big-endian. A reader ignores bytes past these, so a
// later version may append fields.
type Terms struct {
	Door      [33]byte
	Accepts   byte
	Requires  byte
	Flags     byte
	Floor     uint64
	Period    uint32
	MaxAge    uint32
	MaxObject uint32
	LanePort  uint16
}

// ErrTerms is a terms value that does not parse.
var ErrTerms = errors.New("door: not a terms value")

// Bytes is the terms value.
func (t Terms) Bytes() []byte {
	b := make([]byte, 0, TermsLen)
	b = append(b, TermsVersion)
	b = append(b, t.Door[:]...)
	b = append(b, t.Accepts, t.Requires, t.Flags)
	b = binary.BigEndian.AppendUint64(b, t.Floor)
	b = binary.BigEndian.AppendUint32(b, t.Period)
	b = binary.BigEndian.AppendUint32(b, t.MaxAge)
	b = binary.BigEndian.AppendUint32(b, t.MaxObject)
	return binary.BigEndian.AppendUint16(b, t.LanePort)
}

// ParseTerms reads a terms value of version 1 or later.
func ParseTerms(b []byte) (Terms, error) {
	var t Terms
	if len(b) < TermsLen {
		return t, fmt.Errorf("%w: %d bytes, want at least %d", ErrTerms, len(b), TermsLen)
	}
	if b[0] < TermsVersion {
		return t, fmt.Errorf("%w: version %d", ErrTerms, b[0])
	}
	copy(t.Door[:], b[1:34])
	t.Accepts, t.Requires, t.Flags = b[34], b[35], b[36]
	t.Floor = binary.BigEndian.Uint64(b[37:45])
	t.Period = binary.BigEndian.Uint32(b[45:49])
	t.MaxAge = binary.BigEndian.Uint32(b[49:53])
	t.MaxObject = binary.BigEndian.Uint32(b[53:57])
	t.LanePort = binary.BigEndian.Uint16(b[57:59])
	return t, nil
}
