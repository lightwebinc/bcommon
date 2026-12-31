// Package postage is the reference check for Internet Postage: one stamp,
// proven by the coin a minter committed to it, opens one door once.
//
// A stamp is one output of a mined transaction, the sheet, locked to a key
// its minter's identity derives and tagged with the profile's tag. A stamp
// is used by a carrier: a transaction that spends it and can never be mined
// (lock time 4102444800, its one input's sequence 0, its fee zero), whose
// one output is the record, a key, the payload and a signature over the
// payload. The stamp proof a door is handed is Atomic BEEF holding the
// carrier, the sheet, and the sheet's own Merkle path.
//
// Verifier.Check runs one order, the same everywhere, and stops at the
// first failure with its code:
//
//  1. the bytes are within bounds and parse as a stamp proof
//  2. the carrier cannot be mined
//  3. its input is unlocked by exactly one canonical signature
//  4. the payload obeys the profile's rules
//  5. the record's key is the one the named identity derives, and the
//     signature over the payload verifies under it
//  6. the stamp has the profile's tag, and its key is the same identity's
//     (made out to this door, when the door's policy says so)
//  7. the door's policy: face value, not used here before by this
//     carrier (another carrier on a used stamp is refused after step 8,
//     once its signature is checked: REFUSED-FORK then means the minter
//     signed two)
//  8. the carrier's input satisfies the stamp's script, and the sheet's
//     Merkle path leads to a root the header source holds at that height
//  9. the door's policy: the sheet's age and confirmations
//  10. the door's policy, with a view of spends: the stamp is unspent
//
// Steps 1 to 7 are arithmetic. Step 8 asks the header source one question,
// so whatever a liar can get wrong cheaply is refused before it costs the
// door a lookup.
//
// A door that holds sheets (AddSheet) checks a carrier on one with CheckOn.
// When a carrier's sheet is not at hand, CheckClaim proves the rest: steps 2
// to 6 and the carrier's own script, on the stamp rebuilt from what the
// carrier says. It proves who made the carrier, so a door keeps nothing for
// an identity that was only named. It is not a stamp: nothing says yet that
// the sheet exists. A carrier read from a topic is parsed once (ParseObject)
// and judged as parsed (CheckObjectClaim, CheckObjectOn).
//
// The profile is the application's and is frozen at its first mint
// (docs/registry.md); the policy is the door's own, and two doors may
// differ. The vectors are testdata/vectors/postage-v1.json, written by
// tools/vectors, which shares no code with this package.
package postage
