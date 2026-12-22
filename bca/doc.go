// Package bca is certified addresses: an IPv6 address that only one key can
// claim, because its interface identifier is a hash over that key holder's
// registration, mined in a block. The construction is "IPv6
// Bitcoin-Certified Addresses" (IEEE FNWF 2023, arXiv 2311.15842), which
// adapts Cryptographically Generated Addresses (RFC 3972): the RFC's address
// layout, with its hash puzzle replaced by the proof of work of the block
// that mined the registration. What the paper leaves open, its form on BSV,
// is fixed here and in testdata/vectors/bca-v1.json.
//
// # The registration
//
// One output of any mined transaction of the registrant's: a signed PushDrop
// locked to the registrant's registration key, which is the BRC-42 child of
// the identity key under protocol [1, "certified address"], key id
// "registration", counterparty anyone (so anyone recomputes it from the
// identity key). Its fields, in order:
//
//	tag            "ca" 0x01                       3 bytes
//	identity hash  SHA-256(compressed identity)    32 bytes
//	modifier root  RFC 6962 root of the modifiers  32 bytes
//	prefix         the /64 the addresses sit in    8 bytes
//	signature      the registration key's DER signature over SHA-256 of the
//	               four fields above concatenated
//
// The script is the lock-before form go-sdk's PushDrop writes: the
// registration key (compressed, canonical) and OP_CHECKSIG, the five fields
// as minimal pushes, then OP_2DROP OP_2DROP OP_DROP. An output that carries
// the tag as a PushDrop would, as its first field after the key (with any
// number of fields) or as its first push (the lock-after form), but is
// written any other way is refused, not passed over. A transaction holds at
// most one registration.
//
// The signature covers the fields, not the transaction, so anyone may copy
// a registration's lock into a transaction of their own. Such a copy
// certifies nothing: a certificate also carries the acceptance, the
// registration key's signature over the registration's outpoint ("caa"
// 0x01, the txid as hashed, the output index as 4 bytes little-endian),
// which the registrant makes for the registration it made and for no other
// (SignOutpoint). Without it a stranger who copied the lock, and who knows a
// modifier from any certificate shown, could present an address the key's
// holder never made, and in a network that checks source addresses alone,
// send from it in the holder's name. A registration commits its holder to
// every address its modifiers give: each modifier at collision counts 0 to
// 2, under the header of whichever block holds the transaction (a
// reorganization that mines it again gives others), and the acceptance
// covers them all. The key is the
// registration's own, not a stamp's or a payment's, so a station registers
// once and its address outlives the sheets of stamps that pay for its
// traffic. Spending the output withdraws the address: a checker with a view
// of spends (Params.Spends) refuses a withdrawn registration.
//
// # The modifiers
//
// 1 to 32 random 16-byte modifiers, committed by an RFC 6962 tree: leaf
// SHA-256(0x00 || modifier), node SHA-256(0x01 || left || right), split at
// the largest power of two below the count. A proof is the leaf index (below
// the count), the tree size and the audit path, leaf first, verified as RFC
// 9162 section 2.1.3.2.
// Rotating to the next modifier gives a new address under the same
// registration.
//
// # The address
//
//	Hash1 = the leftmost 64 bits of
//	        SHA-256(modifier || header || prefix || collision count || tx)
//	interface id = Hash1 with its three leftmost bits set to sec and the
//	        u and g bits (0x02 and 0x01 of the first byte) cleared
//	address = prefix || interface id
//
// header is the 80-byte header of the block that mined tx, tx the raw
// registering transaction, the collision count 0, 1 or 2 (RFC 3972). sec is
// floor(log2(difficulty) / 16) clamped to 0 to 7, from the header's bits.
// The address must carry no zone. A checker compares Hash1 with the
// interface id ignoring sec, u and g, as RFC 3972 does, so one certificate
// is accepted for up to 32 addresses that differ only in those bits; the
// work rule reads sec from the address it is given.
//
// # The work rule
//
// RuleMainnet, the paper's: the header's hash has at least 16 x (sec + 2)
// leading zero bits, sec read from the address. Leading zero bits are
// counted with the double SHA-256 read as a number, as a difficulty target
// compares it: from the hash's last byte. RuleLab, only by explicit
// parameter: at least Params.LabZeroBits, for a lab chain whose headers
// carry almost no work; an address under it costs a registering
// transaction and nothing more.
//
// # The checker's own chain
//
// Verify binds the certificate's header to the checker's header source:
// the source's header at the Merkle proof's height must be the
// certificate's, byte for byte. The paper checks only the header's work;
// without this check anyone who grinds another header over the real Merkle
// root gets a new address for the same modifier. A header source is
// required. Every Verify asks it for one header at a height the certificate
// names, after parsing a transaction of up to the bound: a checker facing
// strangers fronts a network source with a cache, or loads headers into a
// store (FromStore).
//
// # The certificate
//
// What a registrant hands a checker, once. One binary encoding:
//
//	magic            "cac" 0x02                     4 bytes
//	modifier                                        16 bytes
//	identity key     compressed                     33 bytes
//	prefix                                          8 bytes
//	collision count                                 1 byte
//	header                                          80 bytes
//	tx               VarInt length, then the raw transaction
//	tx proof         VarInt length, then the BUMP (BRC-74)
//	modifier index   1 byte
//	modifier count   1 byte (1 to 32)
//	path length      1 byte (0 to 5), then that many 32-byte hashes
//	acceptance       1 byte length (8 to 72), then the DER signature,
//	                 strict and with a low S
//
// VarInts are Bitcoin's, minimally encoded. Nothing may follow. Version 1
// (magic 0x01) had no acceptance and is refused.
//
// # The derived prefix
//
// A network's inner prefix computed from its topic's TopicID: version 1 is
// fd00::/8 followed by the TopicID's first 40 bits, a /48 (RFC 4193's
// unique local layout). The version, the root and the bit count are a
// PrefixRule, so another root changes no other format.
package bca
