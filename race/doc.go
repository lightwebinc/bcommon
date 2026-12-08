// Package race is a paid race, written once: a payer puts a bounty in one
// output, hosts that advertise are challenged and ranked by first sight,
// and the first K that pass are paid from that one output by rank, each to
// a key BRC-29 derives for it. An application brings its own records,
// routes, challenge and state; this package holds what must be the same for
// every payer and payee of such a race.
//
// Three parts:
//
//   - the decision (settle.go): Rank, Settle and Payouts, the rule that
//     says who is paid and how much, and the derivation prefix and suffix
//     that bind a payout to one race and one rank;
//   - the payee's checks (bounty.go): Bounty names the output a race pays
//     from, and its methods say whether a transaction spends it and whether
//     an output of that spend pays a given payee at a given rank;
//   - the payer's transactions (tx.go): SettlementTx and ReclaimTx over
//     mint.Spend, and SameEffect, which tells a re-encoded copy of a
//     recorded transaction from a different one.
//
// The package keeps no state, reads no network, verifies no proof and knows
// no wire form: a remittance stays each application's own structure, and
// each application verifies a settlement against its headers as its own
// specification says.
//
// Stability: what Payouts, TieKey, DerivationPrefix and DerivationSuffix
// compute is hashed into keys that have been paid. They do not change.
package race
