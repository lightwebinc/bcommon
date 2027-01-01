# Configuration

bcommon is a library. It has no configuration file, reads no environment
variables and keeps no state of its own; everything it needs arrives as a
parameter from the application that imports it. This page lists the
parameters and option structs a caller supplies to the packages named in
its headings, the default each one takes when left at its zero value, and
which values are frozen once an application has used them on chain. A
package with no heading here states its options and defaults in its package
documentation (`go doc github.com/lightwebinc/bcommon/<package>`). Three
packages have pages of their own: `binding` ([bindings.md](bindings.md)),
`contextkey` ([context-keys.md](context-keys.md)) and `principal`
([principal.md](principal.md)).

Two rules run through all of it:

- **What names an application has no default.** The library never fills in
  a derivation, a tag, a wallet profile, an RPC id or a pin-file header, and
  the calls that take a profile, an RPC id, a header or a payload validator
  refuse one left out rather than fall back. A default would quietly re-key
  one application as another, or put one application's name on another's
  requests.
- **Network clients take no proxy by default.** Every default HTTP client in
  the library ignores `HTTP_PROXY`, so a run reaches exactly the hosts in its
  configuration. (The wallet wire dials loopback only, which Go never
  proxies.) A deployment that needs a proxy supplies its own
  `*http.Client`, where the choice is visible.

The settings an application's overlay host module reads from its
environment (`<APP>_...`: the terms route, its budgets and payment
acceptance) are in [host-module.md](host-module.md).

## Frozen once used

These values are hashed into keys, written into transactions or recomputed
by every reader. Changing one after an application has published under it
orphans what was already published: it is a new value, never an edit.

| Value | Where it is set | Why it cannot change |
|---|---|---|
| Derivation protocol (security level and name) and key id | `pushdrop.Derivation`, `carrier.Params.Derivation` | Hashed into every derived locking key (BRC-43) |
| Output tags (funding tag, state tag, any other type byte) | `carrier.Params.FundingTag`, the fields passed to `Derivation.Lock` | What a topic manager admits outputs by |
| Record magic, topic and lookup service names | the application's own code | What hosts and readers key on; see [registry.md](registry.md) |
| A record's bound, its last defined key and the meaning of each key | the arguments to `record.Decode` and the application's own reads | A reader accepts every record within the bound and preserves keys above the last; lowering a bound or re-using a key refuses or misreads records already published |
| The content key's domain strings | `keyed.DomainSymmetric`, `keyed.DomainCommitment` (constants, BRC-369 section 2) | Hashed into every symmetric key and commitment |
| The epoch-wrap domain string | the `domain` argument to `keyed.EpochWrapKey`, `WrapToEpoch` and `UnwrapFromEpoch`; the application's own, recorded in [registry.md](registry.md) | Hashed into every wrapping key; a reader derives another key and no wrap opens |
| The renderer filter's rules and Unicode version | `sanitize` (fixed: Unicode 15.1, `sanitize.UnicodeVersion`) | An application that holds its renderers to a corpus pins it to this table; a later version is a new table and a new corpus |
| Carrier nLockTime 4102444800 and input sequence 0 | `carrier.LockTime`, `carrier.Sequence` (constants) | A reader refuses a carrier with a lower locktime. With `carrier.Params.Exact`, which the `postage` profiles set, it takes these two values only |
| RFC 6962 leaf and node prefixes, the store root rule | `commit`, `store.Root` (fixed) | Every reader recomputes roots with them |
| Canonical CBOR encoding | `cbor` (fixed) | A record's commitment covers its exact bytes |
| Fund-key derivation of a wallet | `bwallet.Profile.FundProtocol`, `FundKeyID` | Changing either strands every coin already paid to the key |
| Funding-tree state file shape | `funding.Tree` JSON tags | Part of the application's state file |
| A payee's record and a host's payment ledger | `payee.Book` and `payee.Payment` JSON tags, `payee.LedgerFile` | Part of the application's state file, and what a host has already written; a later ledger version adds keys and names itself in `"v"` |

The library's own tests use `[1, "vector sample"]` with key ids `object` and
`state`, and the tag prefix `vx`. These are reserved for tests and no
application may use them.

## Derivation: `pushdrop.Derivation`

| Field | Type | Default | |
|---|---|---|---|
| `Protocol.SecurityLevel` | `wallet.SecurityLevel` | none | 0, 1 or 2. Part of the protocol id: `[1, "name"]` and `[2, "name"]` are different protocols |
| `Protocol.Protocol` | `string` | none | the protocol name |
| `KeyID` | `string` | none | the key id within the protocol, 1 to 800 bytes |

The invoice number is `<level>-<name>-<key id>`. Every derivation is
counterparty Anyone; the producer's wallet locks with forSelf true, and a
reader recomputes the key from the identity key alone with
`ExpectedLockingKey`.

`Derivation.Validate` applies go-sdk v1.7.11's BRC-43 rules when the value is
built, rather than at the first mint: a name of 5 to 400 characters (430 for
a `specific linkage revelation ` name) of lowercase letters, digits and
single spaces, measured after trimming and lower-casing, and not ending in
` protocol`. The SDK stays the authority; nothing in the library calls
`Validate` for you.

`Derivation.Lock(ctx, w, originator, fields, sign)` takes the wallet, the
BRC-100 originator presented on every key call, the fields (tag first by
convention), and whether to append the wallet's signature over them.
`pushdrop.DecodeTagged(script, tag, nfields)` takes the tag and the field
count the application expects, tag included.

## Carrier: `carrier.Params` and `carrier.Classify`

| Field | Default | |
|---|---|---|
| `Derivation` | none | locks the record output and the funding outputs. **Frozen** |
| `FundingTag` | none | the one field of a funding output, `<key> OP_CHECKSIG <tag> OP_DROP`. **Frozen** |
| `ValidatePayload` | none; `Validate` refuses a `Params` without one | the payload's own rules, run first inside `Validate`; its error is returned as is |
| `ErrIdentity` | `carrier.ErrIdentity` | the sentinel an identity key that does not parse is wrapped in, so the application words its own refusal |

`carrier.Decode(tx, classify)` takes a `Classify func(payload []byte) (ours
bool, err error)`: `(false, _)` skips an output, `(true, nil)` takes it, and
`(true, err)` refuses the whole transaction. Exactly one output may be taken.

`carrier.Mint(ctx, w, originator, p, payload, funding, vout)` spends output
`vout` of the funding tree; output 0 carries the whole input value, so the
fee is zero. `carrier.MintOnce(ctx, w, originator, p, head, body, tail,
funding, vout)` signs the same carrier for the payload `head || body ||
tail`, which must be two bytes or more, without joining the parts; they stay
unchanged until `Once.AppendTx(dst)` writes the carrier's bytes into `dst`,
the body copied once. The transaction it returns points into those bytes,
so `dst` stays unchanged while the transaction is used, and `TxIDAt` hashes
them in place for its txid: pass it only the carrier's bytes, the returned
slice from the length `dst` had before the call. `carrier.Sweep(ctx, w, originator, p, tree,
vouts, fee, feeVout, feeUnlocker, change, feeRate, floor)` is the kill switch: with a nil
`fee` the fee comes out of the tombstone, otherwise from `fee` with the
remainder to `change`.

Constants, fixed in the library: `LockTime` 4102444800 (2100-01-01T00:00:00Z)
and `Sequence` 0.

## Transaction builders: `mint`

| Parameter | Default | |
|---|---|---|
| `Fees.Rate` | none; `mint.DefaultFees` is `{100, 1000}` | `mint.Rate{Sats, Bytes}`: `Sats` satoshis per `Bytes` bytes of the signed transaction, exactly as miners publish it (ARC's `miningFee`; JSON `{"satoshis", "bytes"}`). The fee is `ceil(size * Sats / Bytes)` in integer arithmetic; a fee that overflows 64 bits, or `Sats` over zero `Bytes`, is `mint.ErrRate` |
| `Fees.SatPerByte` | none | the older whole-number rate, read only when `Rate` is zero, as `Rate{SatPerByte, 1}`. A `Fees` written before `Rate` existed means what it meant |
| `Fees.Floor` | none; `mint.DefaultFees` is 100 | the least fee a transaction pays, in satoshis |
| `Fees.Dust` | zero, which means `Floor` | the least change kept as an output; change below it goes to the fee. `mint.DefaultFees` sets 100 |
| `Fees.MaxRate` | none; `mint.DefaultFees` is `{100, 1000}` | caps `Rate` (and `SatPerByte`): a rate above it is lowered to it |
| `Fees.Max` | none | the most one transaction may pay in fee; a fee above it is refused with `mint.ErrFeeTooHigh` rather than paid |
| `Input{Tx, Vout, Unlocker}` | none | an input's source transaction, output index and the template that signs it. The template keeps key material out of `mint` |
| `change` | none; a nil script is `ErrNoChange` | where the fee input's remainder goes |

Three fee policies are named:

| Name | Rate | Floor | Dust | |
|---|---|---|---|---|
| `mint.DefaultFees` | `{100, 1000}`, capped there | 100 | 100 | the network's rate and never more; the floor is what 1000 bytes pay at that rate |
| `mint.NetworkFees` | `{100, 1000}` | 1 | 1 | the network's rate with no padding: a 225-byte payment pays 23 satoshis |
| `mint.LegacyFees` | `SatPerByte` 1 | 250 | 250 (from `Floor`) | `DefaultFees` until the network rate became the default; test vectors that pin fee amounts name it, so a change of default never moves a pinned byte |

`Fees.For(size)` is the fee for a signed size under the policy, and
`mint.ParseRate("100/1000")` reads a rate written as a flag (a bare whole
number is satoshis a byte). `Rate.Cmp` compares two rates by value and
`Rate.Clamp(lo, hi)` holds one to bounds.

`FundingTree(lock, count, sats, fee, change, fees)` builds `count` outputs of
`sats` each under `lock` (normally `carrier.FundingLock`), plus change.
`count` is 1 to `mint.MaxFundingOutputs` (1023), so that a sweep of every
funding output of a tree with one fee input stays within 1024 inputs; a
larger count is an error wrapping `mint.ErrTreeTooLarge`, returned before
anything is signed.
`Transition(lock, sats, prev, fee, change, fees)` takes a nil `prev` for a
create and the previous token (with its unlocker, which is required) for an
update. `Payment(ctx, dest, sats, fee, change, fees)` pays `dest`, normally a
BRC-29 destination from `bwallet`.

## Fee policy: `feepolicy`

A `feepolicy.Source` answers the `mint.Fees` a build uses now. `mint` itself
reaches no network; the policy fetch lives here.

- `feepolicy.Static(fees)` is a fixed policy, the default.
- `*feepolicy.ARC` is the policy a broadcaster publishes at
  `GET /v1/policy` (ARC, and arcade, which answers the same shape). It is
  opt-in, and its URLs follow the broadcaster a deployment settles through.

| `ARC` field | Default | |
|---|---|---|
| `URLs` | none | broadcaster URLs; a bare host is asked at `/v1/policy`, a URL with a path at that path plus `/policy` (so `https://arc.taal.com/v1` and `https://arcade.gorillapool.io` both work) |
| `Key` | none | a bearer token |
| `Base` | none | the fees returned with the policy's rate in place of their own: floor, dust and `Max`, and the rate used when no policy is at hand |
| `Min`, `Max` | `DefaultMinRate` `{100, 1000}`, `DefaultMaxRate` `{100, 1000}` | the policy's rate is raised to `Min` and lowered to `Max`; `Max` is also set as `Fees.MaxRate` |
| `TTL` | 5 minutes | one fetch per TTL, also after a failure |
| `Stale` | 24 hours | how long the last good answer is used while the endpoints fail; after it, `Base`'s rate |
| `Timeout` | 5 s | the fetch bound; a mint never waits longer on the policy |
| `Client`, `Note`, `Now` | no proxy; none; `time.Now` | |

An answer is held to `policy.miningFee` as whole numbers, satoshis at least
1 and bytes 1 to 1e9 (`ParsePolicy`, refusing as `ErrPolicy`): GorillaPool's
testnet ARC publishes 0 satoshis today, which is refused. Across several
URLs the highest rate is taken (a transaction must be accepted by whichever
is used) and the lowest stated `maxtxsizepolicy` and `maxscriptsizepolicy`
(`ARC.Policy`). `ARC.Fees` never fails on the network; `ARC.Status` says
what it used (`arc`, `cache` or `static`), how old, and the last error, for
a metric or a status line.

`feepolicy.Config` is the fee block of an application's configuration,
keys sorted:

```json
"fee": {
  "dust": 100,
  "floor": 100,
  "max_rate": {"bytes": 1000, "satoshis": 100},
  "max_tx": 0,
  "min_rate": {"bytes": 1000, "satoshis": 100},
  "policy_urls": ["https://arcade.gorillapool.io"],
  "rate": {"bytes": 1000, "satoshis": 100},
  "source": "static"
}
```

Every key is optional; `Config.Fees(defaults)` lays it over `defaults`
(usually `mint.DefaultFees`) and `Config.Build(defaults)` returns the
`Source`: `static` (the default) or `arc` (also `arcade`), which needs
`policy_urls`. `ParseConfig` refuses unknown keys. `MergeLegacy(c,
satPerByte, floor)` folds the older keys `fee_sat_per_byte` and
`fee_floor` in as `rate {fee_sat_per_byte, 1}` and `floor`, and refuses
either beside the new key it aliases.

## Funding-tree state: `funding.Tree`

The application stores this struct in its own state file. Its JSON field
names (`identityKey`, `txid`, `rawHex`, `bumpHex`, `beefHex`, `height`,
`sats`, `count`, `next`, `funder`) are part of that file's format. `BeefHex`
is kept while the tree is unmined and cleared once `BumpHex` is set; `Funder`
is the application's own note and nothing in the library reads it.

## Stores and records: `store`, `cbor`

| Bound | Value | |
|---|---|---|
| `cbor.MaxDepth` | 16 | levels the decoder accepts below the outermost item, which is at depth 0 (17 levels when the outermost item counts as level 1) |
| `store.MaxRefs` | 64 | stores one record may commit to |
| `store.MaxRefMembers` | 8 | members in one refs entry (four are defined) |
| `store.MaxRefName` | 64 bytes | a store name, and a manifest member's name and type |
| `store.MaxMembers` | 1024 | members in one manifest |
| `Manifest.Body(bound)` | caller's | the body bound of the record that will carry the manifest; the application's, because it follows what that application's records may carry |

Where the refs value sits in a record, and which record kinds may carry one,
belong to the application: the codec works on the array value alone.
`store.MemberOverhead` is the measured encoded cost of one member apart from
its name and type, for sizing a manifest before minting its members; it is
read-only.

## Application records: `record`

| Argument | Where | |
|---|---|---|
| `max` | `Decode`, `DecodeMap`, `Encode` | the record's bound in bytes, checked before the decoder runs and on what the encoder wrote; the application's, per record kind |
| `last` | `Decode`, `Split`, `CheckExtra`, `CheckExtraKeys` | the last key this version defines; keys above it are preserved in `Fields.Extra` |
| `magic` | `Decode`, `Fields.CheckMagic`, `Claims` | key 0's value, four bytes: the application's tag prefix, a letter and a version byte |
| `defined` | `CheckExtra` | how many defined pairs the record writes, so that they and the preserved ones are at most `MaxKeys` together |

`MaxKeys` (64) bounds the entries of every record map and is fixed. Each
reader takes the key's own bounds: `Uint(k, lo, hi)`, `BytesN(k, n)`,
`BytesRange(k, lo, hi)`, `Array(k, max)`, `List32(k, max)`.

## Chain tokens: `chaintoken`

`ReadWire(b, bound)` and `Stored(b, bound)` take the host's BEEF bound in
bytes; zero means `DefaultMaxBEEF`, 256 KiB, which is also the floor a host
should keep its own bound at or above, so that every host admits what any
conforming publisher sends. `ReadOutput(o, vout, nfields)` takes the number
of fields before the signature the application's token carries. The tag,
the record codec, the derivation (`pushdrop.Derivation`) and the rules a
token keeps against its predecessor are the application's; `Mined` takes
the host's own header source, and `MinedCheck` returns an error, apart
from a proof that fails, when that source could not be asked.

## Payments: `purse.Purse`

| Field | Type | Default | |
|---|---|---|---|
| `Embedded` | `*bwallet.Embedded` | none | the wallet: identity key and coin pool |
| `NewPayer` | `func() *producer.Payer` | none | a payer over the wallet's pool, for a payment's fee coin and change |
| `Fees` | `mint.Fees` | none | the payment's fee policy |
| `MaxPay` | `uint64` | 0 | the most one `CreateAction` pays, in satoshis; zero pays nothing |
| `Settler` | `publish.Settler` | none | the leg an internalized payment is broadcast on |
| `Asset` | `*nodeapi.Asset` | none | the node a payment's proof is read from, and its inputs checked against |
| `Chain` | `nodeapi.Chain` | none | the same in `Asset`'s place, from a chain view that needs no node |
| `Headers` | `chaintracker.ChainTracker` | none | what an incoming payment is verified against before anything is broadcast; `Check` refuses without one |
| `Wait` | `time.Duration` | `producer.DefaultTimeout` | how long `Await` waits for a payment to mine |
| `Poll` | `time.Duration` | `producer.DefaultPoll` | how often it asks |

`CreateAction` pays exactly one P2PKH output funded by this wallet and
refuses any other shape (`ErrRefusedAction`). After the question is
answered the caller calls `Settle` when the host accepted a payment, which
keeps the last one made and refunds the rest, or `Refund` when it did not.
The refusals an application words itself are sentinels: `ErrOverMaxPay` (the
application names the setting that raises the cap), `ErrNoNode` and
`ErrNoSettler` (it names the settings that supply them) and `ErrNotMined`
(it says what to run again). A payment the network will never mine is a
`*RefusedError`.

## Payee: `payee`

### `payee.Settler`

| Field | Type | Default | |
|---|---|---|---|
| `App` | `string` | none, refused when empty | the application's name: a payment is internalized with the description `<App> priced question <class>` and the labels `<App>` and `payee` |
| `Payer` | `payee.Payer` | none, refused when nil | the payee's `*purse.Purse`, set up for the payee leg (`Settler`, `Asset`, `Headers`, `Wait`, `Poll`) |
| `Record` | `payee.Record` | none, refused when nil | what is settled and what was refused, kept across runs; `payee.Saved` makes one of a `payee.Book` and the application's save |
| `Pool` | `payee.Pool` | none: the report shows an empty pool | the payee's `*bwallet.Pool`, read for the report |
| `InFlight` | `int` | `DefaultInFlight` (16) | payments broadcast and not yet mined at once, 1 to `MaxInFlight` (64); outside that, `Settle` refuses to run |
| `Words` | `func(error) error` | `payee.Words` | the application's wording of the purse's refusals: which setting names the node or the leg, what to run again |
| `Out`, `Warn` | `io.Writer` | none: nothing is written | a line for each payment settled and the report; a line for each payment not settled, refused, or (from `ReadLedgers`) skipped |

`Settle` returns an error only when the run cannot go on: a `Settler` not set
up, or a `Record` that does not persist. A payment not settled, a context
that ended among them, is counted in the `Report`, named on `Warn`, and left for the next run;
`Report.Problem` is the line an application ends such a run with, under its
refusal status. A run is idempotent: a payment the record holds as settled
or refused is counted and not touched, so the command is safe on a timer.
Two runs over one home at once are the application's to prevent, as for any
command that writes its state.

### The ledger

| Name | Value | |
|---|---|---|
| `LedgerFile` | `payments.jsonl` | the ledger's name in a host's state directory |
| `LedgerV1` | 1 | `txid`, `beef`, `outputIndex`, `satoshis`, `derivationPrefix`, `derivationSuffix`, `senderIdentityKey`, `class` |
| `LedgerV2` | 2 | adds `inputs` (every outpoint the payment spends, `<txid>.<index>`) and `at` (Unix seconds) |
| `LedgerVersion` | `LedgerV2` | the latest this package reads, and the one `Payment.Line` writes |
| `MaxLine` | 16 MiB | the longest line read |

A line names no version up to `LedgerV2` and is told apart by its shape. A
later version writes its number in `"v"`; `Settle` reports such a line as not
settled (`ErrNewerLedger`) and leaves it in the ledger for a reader that
knows it. A line that does not parse, one cut short by a crash, is skipped:
its question was never answered.

### The payee key and the home

The payee's home is a `bwallet` directory: its root key in `identity.json`
(`payee.IdentityFile`) is the payee key, and its pool is where settled
payments go. `HomeKey(dir, app)` reads the key; `app` names the command that
makes a home, in the error for a directory that is not one. `KeyEnv(app)` is
the host's variable, `<APP>_PAYEE_KEY`; `KeyLine` is the line that sets it;
`CreateKeyFile` writes that line to a new file at mode 0600 and never over
one (`ErrKeyFileExists`), and returns what the command says when it has.
The flags that choose a file or standard output are the application's.

## Payment acceptance: `acceptance`

### `acceptance.Policy`

The zero `Policy` holds every payment for its block. `DefaultPolicy()` is
the recommended starting point.

| Field | Type | Default (`DefaultPolicy`) | |
|---|---|---|---|
| `ThresholdSats` | `uint64` | 25,000,000 | the largest payment the fast path takes; inclusive |
| `ThresholdCents` | `uint64` | 0 | the threshold in US cents, converted through `Price`; with `ThresholdSats` set too the smaller applies |
| `Price` | `PriceSource` | none | the price a cents threshold converts through; any error, a zero price or one older than `MaxPriceAge` makes the threshold zero |
| `MaxPriceAge` | `time.Duration` | 1h | how old a dated price may be; an undated price (`StaticPrice`) never goes stale |
| `Window` | `time.Duration` | 1h | how long a fast payment counts against its payer and the total unless it mines first; zero counts it until it mines or is released |
| `PayerLimit` | `uint64` | 25,000,000 | satoshis one payer may have on the fast path and unmined within `Window`; zero allows nothing |
| `TotalLimit` | `uint64` | 250,000,000 | the same across every payer; zero allows nothing |
| `Agree` | `int` | 0 (one) | how many status sources must answer a fast payment accepted |
| `Wait` | `time.Duration` | 10s | how long the fast path waits for that acceptance |
| `Watch` | `time.Duration` | 0 | how long it keeps watching for a conflict before it answers fast |
| `Poll` | `time.Duration` | 500ms | the pace of both, and of `Confirm` |

`DefaultThresholdSats` is 25 US dollars at 100 US dollars a coin: below that
price it is worth less than 25 dollars, which is the safe side. Review it
against the price on a schedule, or set `ThresholdCents` with a price source
the application trusts. The library names no live price service;
`StaticPrice` is a fixed price and `CachedPrice` asks a source at most once
per `TTL`, answering its last good price with that price's own date, so
`MaxPriceAge` still ends it.

### `acceptance.Verifier`

| Field | Type | Default | |
|---|---|---|---|
| `Policy` | `acceptance.Policy` | zero, holds everything | the rule |
| `Exposure` | `*acceptance.Exposure` | none: nothing is fast | what the fast path has taken and not seen mined, and the flagged payers; `NewExposure` |
| `Headers` | `chaintracker.ChainTracker` | none, refused | the receiver's own headers: SPV and every proof |
| `Settler` | `publish.Settler` | none: nothing is fast | the receiver's broadcast leg |
| `Status` | `[]acceptance.StatusSource` | none: nothing is fast | broadcasters asked for the network's verdict (`*publish.Arcade`) |
| `Spends` | `acceptance.SpendView` | none, not asked | the node's spend view (`*nodeapi.Asset`); when set it must answer for every input |
| `Proofs` | `acceptance.ProofSource` | none | where `Confirm` and `Monitor` read a proof (`*nodeapi.Asset`) |

A `Payment` names the transaction (read from its BEEF through `guard`), the
payer it is charged to (an identity key; payers that give none share one
charge), the `Output`s it must hold (the scripts the receiver derived), and
the payer's `Ask`. A payer may ask to be held; asking to be fast changes
nothing.

### `acceptance.Monitor`

| Field | Type | Default | |
|---|---|---|---|
| `Verifier` | `*acceptance.Verifier` | none | the sources and the `Exposure` it releases and flags in |
| `MaxAge` | `time.Duration` | 0, never | how long a fast payment may stay unmined before it is reported `Unmined` |
| `Hook` | `func(acceptance.Event)` | none | each `Confirmed`, `DoubleSpent`, `Refused` or `Unmined` payment |

## Test chain: `testchain.Chain`

`New(start)` is a chain whose tip is at height `start`. `Hold` keeps
accepted transactions unmined until `Mine`; `HoldIf` holds only those it
answers true for; `Refuse` refuses a transaction with the reason it
returns; `Busy` answers 503 to the RPC and the broadcaster. `Maturity` (100)
and `CoinbaseValue` are fixed. It is for tests and local trials only.

Every height has a real 80-byte header (`Bits`, `GenesisTime`), whose hash
is the block's hash on every route, and the chain answers as a chaintracks
v2 service under `/chaintracks/v2` and `/arcade/chaintracks/v2`, so a
wallet-toolbox wallet on network `tstn` runs on it. The routes, the
headers and `devchain fund` are in [devchain.md](devchain.md).

`Send` takes a transaction the chain already holds again, with nothing done
and no error. A node's `sendrawtransaction` may instead refuse one it
already has, and `RefuseKnown` (off by default; `SetRefuseKnown` while the
chain serves) models that: `Send`, and so the RPC and the ingress, refuse
such a transaction with `ErrAlreadyKnown`, whose text is
`txn-already-known`. The broadcaster under `/arcade` answers the status of
a transaction it holds either way, as an ARC-compatible broadcaster does.

`SpendElsewhere(txid, vout, by)` marks an output spent by a transaction the
chain took from someone else. A transaction the chain already holds that
spends the same output is displaced: the chain keeps it and goes on serving
it under `/api/v1/tx/`, as a node may, while the UTXO view names `by` as the
spender. That is the case `producer.Trees.Recover` answers `CoinSpent` for.
The chain does not drop a displaced transaction from the ones `Mine` mines,
so a test of that case does not call `Mine` afterwards.

## Wallet: `bwallet`

### `bwallet.Profile`

Required, with no default. `Profile.Validate` names the first field missing
or unusable, and `Create`, `Open`, `OpenIdentity`, `FromKey` and `OpenPool`
call it before touching the disk.

| Field | |
|---|---|
| `FundProtocol` | the fund key's protocol, derived with counterparty self. The security level is taken as given (0 is valid). **Frozen** once coin is paid to the key |
| `FundKeyID` | the fund key's key id. **Frozen** once coin is paid to the key |
| `FundBasket` | the one basket `ListOutputs` answers for; lowercase letters, digits and spaces |
| `Version` | what `GetVersion` answers |
| `LegacyPoolFile` | a bare file name the coin file had before `wallet.json`, adopted in place when `wallet.json` is absent. Required even with no earlier name: then use a name no program writes, such as `<application>-pool.json`. It may not be `wallet.json` or `identity.json` |

### Directory layout

`Create(dir, profile)` writes a new identity and refuses a directory that
already holds one. `Open(dir, profile)` reads one and treats a missing pool as
empty. The directory is mode 0700 and holds `identity.json` (the root key as
WIF) and `wallet.json` (the spendable outputs), both 0600 and both written
atomically. `OpenIdentity(path, pool, profile)` opens a second identity
file that shares the primary's pool, for a key rotation; pass the primary's
profile. `FromKey(key, pool, profile)` is the same over a key the caller
holds in memory and never writes (a context key from `contextkey`): it
takes a payment to that key into the shared pool, and spends what it took.
`OpenPool(dir, profile)` opens the coin without an identity, for a
directory whose key lives in a wire wallet.

### `bwallet.Embedded` and `bwallet.Signer`

| Field | Default | |
|---|---|---|
| `Embedded.Chain` | nil | the tip height source (`headers.Client` satisfies it). Without one, `GetHeight` answers `ErrNoChain` and coinbase outputs are reported not spendable |
| `Embedded.Mainnet` | false | address prefix and the `GetNetwork` answer; a private chain answers testnet |
| `Embedded.Originator` | empty | the BRC-100 originator on every key call the wallet makes for itself |
| `Signer.Interface` | none | the wallet that signs: an `Embedded`, or one reached through `wirewallet.Dial` |
| `Signer.Identity` | none | the root public key |
| `Signer.Originator` | empty | originator on every call |
| `Signer.Mainnet` | false | address prefix where one is rendered |
| `Signer.Profile` | none | the fund methods refuse an incomplete profile; calls that never touch the fund key work without one |

### Funding on mainnet and testnet

Users hold no coinbase, so on mainnet and testnet the pool is funded from a
payment the user sends from their own wallet to `FundAddress(mainnet)`, and
the application imports it once, checked:

- `ImportBEEF(ctx, beef, fund, headers, ImportOptions)` takes the payment
  as the BEEF (or Atomic BEEF) the user's wallet hands over, with no
  lookup. A mined payment's proof must verify against `headers`. An unmined
  one is accepted by default (`ImportOptions.RefuseUnmined` refuses it) when
  it is final and every parent carries a proof `headers` hold
  (`ErrUnprovenParent` otherwise), and its scripts verify against those
  parents.
- `ImportTxid(ctx, txid, fund, chain, headers)` fetches a mined payment and
  its proof from a chain view (`nodeapi.ParseChain`, a node, WhatsOnChain)
  and checks the proof; a payment not mined yet is `ErrUnmined`. When the
  view also answers spends (every one `ParseChain` builds does), each output
  paying `fund` is checked for a spend first: one shown spent is left out,
  every one spent is `ErrSpent`, and one the view cannot answer for
  (`nodeapi.ErrSpendUnknown`) fails the import. With no node, "unspent" is
  WhatsOnChain's word and is trusted: no proof of absence exists, while a
  proof and a named spender are checked.

Either returns an `*Import`: the outputs paying `fund` as `[]Output` for
`Pool.Add` (`ErrPaysNothing` when there are none), their total, and whether
the payment is mined and at what height. A mined payment's outputs carry
`Raw`, `Bump` and `Height` and are spendable at once (they are not
`Coinbase`). An unmined payment's outputs are `Unproven`, held back until a
`producer.Collector` with `Pool` set collects the proof by txid (its
`Proofs` needs a source that knows a transaction the wallet broadcast, such
as `Source` set to the chain view), and `Import.BeefHex` is the BEEF to keep
for it meanwhile, from which a `producer.Kept` loader rebuilds it
(`funding.Rebuild`) should `Allow` let it pay a fee before then.
Alternatively a BRC-100 wallet reached through
`wirewallet.Dial` signs as the `Signer.Interface` and pays for each funding
tree through `producer.Trees.Fund`. Both are worked through in
[examples.md](examples.md#fund-a-wallet-on-mainnet-or-testnet).

### Funding a running producer: `producer.Inbox`

A running producer holds its home's lock and its pool in memory, so a fund
command must not import into that pool from a second process. When
`homelock.Lock` answers `ErrInUse`, the fund command instead puts the
payment's BEEF in the home's inbox (`Inbox{Dir}.Put(txid, beef)`, no lock
needed; the BEEF must carry the txid; written whole and renamed into
place), and the running producer calls `Inbox.Drain(ctx, take)` between
spends, on the goroutine that owns the pool, with `take` its own import
(`chaincfg.View.FundBEEF` and a save). With `Busy` set (for example
`trees.Minting() || payer.Holding() > 0`) a drain during a spend does
nothing and answers `ErrInboxBusy`.

Drain first claims a payment (moves it to `Dir/taking`), then:

| Outcome of `take` | What happens to the file |
|---|---|
| nil | moves to `Dir/taken`; the same txid put again is not imported again |
| an error wrapping `producer.ErrInboxRefused` (does not pay this home, does not parse), or a BEEF that does not carry its txid | moves to `Dir/refused`, with the reason in `<txid>.why` |
| any other error (a node that did not answer) | back to `Dir`, tried at the next drain; after `MaxInboxTries` (5) to `Dir/quarantine` with the reason |

A payment that may have been imported already (a claim left in
`Dir/taking` by a run that stopped mid-import, or one whose earlier import
failed, perhaps after it added the outputs) may have had its outputs spent
since, so it is imported again only when `Inbox.Unspent` says every output
it pays is unspent; otherwise (no `Unspent`, or an output spent) it goes to
`Dir/quarantine` for the operator. A take cut short by the caller's context
is not counted as a try; a try that cannot be counted (`<txid>.tries` not
written) quarantines the payment. A nil `Busy` is no guard: the caller then
promises to drain only between spends. A payment is at most
`MaxInboxBEEF` (16 MiB).

A payment, tree or token settled through arcade with no network verdict
(`publish.ErrUnresolved`) is held unproven like one accepted, and its fate
comes later through `producer.Collector`. An application's `Pending.Refused`
callback that gives coins back to the pool should do so only for a
refusal that names a mined competing spend (`errors.Is`
`nodeapi.ErrDoubleSpent` with a mined spender): a transaction only arcade
called refused may still mine, and a coin given back would be spent twice.

### Coinbase funding (regtest only)

Coinbase: only on a regtest chain you run (development and tests).

`FundFromCoinbase(ctx, signer, pool, rpc, asset, blocks, batch)` mines
`blocks` blocks paying the fund address and adds the coinbase outputs to the
pool. `batch` is how many blocks one `generatetoaddress` call asks for; 0
means `DefaultFundBatch` (30). A coinbase output is spendable once
`CoinbaseMaturity` (100) blocks bury it. `Rescan(ctx, signer, pool, asset,
from, to)` recovers outputs a stopped run did not record. Both need a node;
none of the examples run them.

`PaymentProtocol` is BRC-29's fixed protocol (`[2, "3241645161d8"]`). It is
read-only.

## Wallet wire: `wirewallet`

`Dial(originator, base, timeout)` connects to a BRC-100 wallet over the
wallet wire. `base` must be an `http` URL on a loopback address or
`localhost` (`CheckURL`); anything else is `ErrNotLoopback`, because the wire
carries no authentication. A remote wallet is reached through its gate
(below) or a tunnel. `timeout` bounds each call; 0 means none. A redirect
is not followed, so a call's arguments go nowhere but `base`. `Serve(w)`
returns the handler for the other end.

A refusal keeps its reason. `Serve` answers an error the wallet itself
returned (a refusal by its own policy included) as the wire's error frame
with the wallet's words, which the caller reads as the wallet's error. A
failed `createAction` or `signAction` is a 502 with the reason instead,
since the wallet may have spent before it failed, and a gate in front gives
back the spend of an error frame. That includes a wallet's honest decline
(a spend its own policy refuses): the client sees a `*CallError` with status
502, and the wallet's words in `CallError.Reason`. A request no wallet method was reached for
(arguments that do not decode) is an HTTP 400 with the reason. On the
client, through `Dial` or the gate's `DialAuth`, any status other than 200
is a `*CallError` (call, status, the body's reason):
`errors.Is(err, ErrPolicy)` for 401 or 403 (a policy, ceiling or rate
refusal: read `Reason` before asking again) and
`errors.Is(err, ErrBadRequest)` for 400, 404, 405 or 413. Through a gate the
error still wraps `ErrRefused` as well. An answer on the plain wire is at
most `MaxAnswer` (64 MiB). The wire itself is unchanged.

### A wallet past loopback: the gate

`DialAuth(originator, AuthConfig)` and `DialAuthURL(originator, url,
timeout)` reach a wallet on another machine through its gate. The URL is

```text
auth+https://host:port/?identity=<wallet identity key>&key=<caller key file>#<pin>[,<next pin>]
```

| Part | Meaning |
|---|---|
| `host:port` | where the gate listens; only where to connect, not what is trusted |
| `identity` | the wallet's identity key, 66 hex characters. Each session is made with this key named, so a handshake answered by any other key is refused before a request is sent, and an answer signed by another key is refused |
| `key` | the caller key's file: 64 hex characters, mode 0600 (`LoadCallerKey`; `NewCallerKey` writes one). Its public key is the subject the gate's policy names |
| fragment | one pin, or two during a rotation: the SHA-384 of the gate's TLS key (its SubjectPublicKeyInfo), 96 lower-case hex characters (`Pin`) |

The connection is TLS 1.3 with key exchange on P-384, an AES-GCM suite, and
a gate key that is ECDSA P-384 and one of the pins; anything else is
refused (`ErrPin`, `ErrTLS`), and there is no fallback to the system's
certificate authorities. The certificate's name, issuer and dates are not
checked: the pin names the exact key. Go picks the TLS 1.3 suite itself and
prefers AES-128-GCM where the processor has AES instructions, so both
AES-GCM suites are accepted. Inside the connection each call is one
BRC-104 request, `POST /<call>` with the call's wire parameters as the
body and the originator in `x-bsv-wallet-originator` (signed with the
request), and the answer is the wire's result frame. A refusal is
`ErrRefused` with the gate's status and reason. A gate that restarted has
forgotten the session; the client makes a new one and sends the request
once more.

`ServerTLS(cert)`, `ClientTLS(pins)`, `NewGateCertificate()` and
`LoadGateCertificate(certFile, keyFile)` are the TLS layer for a gate and
its tests.

The caller key and the gate's TLS key must be regular files owned by the
process's user with no group or other permission bits; the gate's
certificate may be readable but not writable by others. A symbolic link is
refused (`ReadOwnedFile`). An originator is at most `MaxOriginator` (250)
bytes.

Every client this package and `jsonwallet` build keeps up to
`MaxIdleConnsPerHost` (64) idle connections to a wallet (`NewTransport`), so
calls in parallel reuse their connections rather than open new ones.

## Wallet gate: `walletgate`

`Gate` is the `http.Handler` behind a gate's authentication layer. For each
call from a caller the policy lists, it names what the call asks (`Ask`),
asks `Decider` for every permission, holds every `createAction` to the
caller's `Limits`, writes a receipt (`Log.Decide`), and only then asks the
wallet; the answer leaves after a second receipt (`Log.Done`) with its
SHA-384. A refusal of a listed caller is 403 with a receipt.

A request refused before a listed caller is known writes no line of its
own: no authenticated identity (401), a caller the policy does not list
(403, checked before the body is read), an unknown call (404, recorded as
`?`), a method other than POST (405), arguments that do not parse (400) or
a body over the bound (413). These are counted in memory by reason, with
the first `PrefixLen` (16) hex characters of up to `MaxPrefixes` (32)
caller keys and the rest as `other`, and `Log.Flush` writes one chained
`refusals` line with the counts when any are held. A listed caller's
refusals, those over its day's limits included, are written each to a
line up to a burst of 20, refilled at one a second; past that they are counted the same way
(`refusals over the caller's rate`).

| `Gate` field | Default | |
|---|---|---|
| `Wallet` | required | the wallet behind the gate. Wrap a wallet in the gate's own process with `Own(w, before)`, so that its `createAction` errors from before a broadcast count as its own answer (below) |
| `Self` | required | the wallet's identity key, so a counterparty given as that key is named `self` |
| `Identity` | required | the authenticated caller of a request; for go-bsv-middleware, `middleware.ShouldGetAuthenticatedIdentity(r.Context())`. An error is an unauthenticated request |
| `Callers` | required | who is listed, checked before a body is read, and each caller's `Limits` |
| `Decider` | required | decides each permission; an error is a refusal |
| `Log` | required | the receipt log (`OpenLog`) |
| `CallTimeout` | 2 minutes | how long the gate waits on the wallet for one call |
| `Notify` | none | told of each refusal written and each failure to record, for the operator's log |

The wallet is called with the request's context detached
(`context.WithoutCancel`) and the gate's own timeout, so a caller that goes
away does not cut a spend short. `MaxParams` (1 MiB) bounds a call's
arguments, and `MaxActionParams` (32 MiB) those of `createAction` and
`internalizeAction`; `LimitFor(call, limits)` is the bound for one caller,
which a server applies to the body before authentication too.

Permissions name a call by its BRC-43 terms, normalized as BRC-43 says, and
invent nothing beside them. A grant is a permission listed in full: there
are no wildcards.

| Permission | Asked by |
|---|---|
| `wallet:<call>:<level>:<protocol>` | a key call (`getPublicKey`, `encrypt`, `decrypt`, `createHmac`, `verifyHmac`, `createSignature`, `verifySignature`, `revealSpecificKeyLinkage`) at level 0 or 1 |
| `wallet:<call>:2:<protocol>:<counterparty>` | the same at level 2: `self`, `anyone` or the key in hex; an unset counterparty is the wallet's default for the call (`anyone` for `createSignature`, `self` otherwise). The wallet's own key is named `self` and the anyone key `anyone`, however given |
| `wallet:<call>:privileged:...` | the same, asked privileged |
| `wallet:getPublicKey:identity` | the identity key |
| `wallet:createAction`, and `wallet:createAction:basket:<basket>` for each basket an output names | an action |
| `wallet:internalizeAction:payment`, `wallet:internalizeAction:basket:<basket>` | an action taken in, per output |
| `wallet:listOutputs:basket:<basket>`, `wallet:relinquishOutput:basket:<basket>` | a basket's outputs |
| `wallet:acquireCertificate:<type>:<certifier>` | a certificate taken in: its type in hex and the certifier's key |
| `wallet:proveCertificate:<type>:<certifier>:<verifier>` | fields of a certificate revealed to a verifier |
| `wallet:revealCounterpartyKeyLinkage:<counterparty>:<verifier>` | the linkage to one counterparty revealed to a verifier (with `privileged:` before the keys when asked privileged) |
| `wallet:<call>` | every other call, which has no terms |

A basket is named as given, as the wallet takes it (no case folding). Some
names are refused whatever a policy grants (`reserved`): a protocol that
begins `admin`, and a basket that is `default` or begins `admin` (compared
after trimming, without case). The key ID is never part of a permission;
the receipt records it as given, up to `MaxTerm` (800 bytes, BRC-43's
bound; a longer one is refused as bad arguments). `Notify` is given a
short form of the receipt: each text field clipped to 200 bytes, at most
eight permissions, no evidence.

A `createAction` spends the satoshis its outputs carry, counted whole
whatever basket an output goes to, plus an estimated fee: its size (10
bytes, 34 for change, 148 for each input it names and for two funding
inputs, and each output's script) at the policy's `fee_per_kb`, times
`fee_margin_pct`. The size is a floor, not what the wallet will pay: a
wallet that funds the action from more inputs pays more, which is what
the margin is for. Every
`createAction` is held to the ceilings, a zero-satoshi one too, so a caller
with no `spend_per_call` takes no action at all.

`Policy` (`LoadPolicy`, `ParsePolicy`) is a gate's own `Decider` and
`Callers`, from a JSON file that is a regular file owned by the gate's user
and not writable by group or others:

```json
{"fee_per_kb": 100, "fee_margin_pct": 150,
 "callers": [{"key": "02…", "name": "web-1",
  "allow": ["wallet:getPublicKey:identity", "wallet:createSignature:1:bdns fund"],
  "spend_per_call": 10000, "spend_per_day": 1000000,
  "calls_per_day": 100000, "max_action_bytes": 4194304}]}
```

| Field | Default | |
|---|---|---|
| `fee_per_kb` | 100 | satoshis per 1000 bytes in the fee estimate |
| `fee_margin_pct` | 150 | the fee estimate times this, in percent; at least 100 |
| `spend_per_call` | 0 | satoshis one `createAction` may spend, fee included; 0 allows none |
| `spend_per_day` | 0 | satoshis a caller may spend in one UTC day; at least `spend_per_call` |
| `calls_per_day` | 10000 when absent | calls a caller may make in one UTC day, every call counted; 0, given, allows none |
| `max_action_bytes` | 0, 32 MiB | the bound on one `createAction` or `internalizeAction` body |

An unknown field, a key that is not compressed, a caller listed twice, a
permission that does not begin `wallet:` or holds `*`, a per-call ceiling
above the per-day one, a `max_action_bytes` below 0 or above 32 MiB and a
`fee_margin_pct` from 1 to 99 are refused. borg's
`enforce` fits `Decider` with the caller key as the subject; its signed
receipt goes in `Decision.Evidence` and so into the gate's receipt.

The receipt log (`OpenLog(path, now)`) is one JSON line a record, mode 0600,
appended and synced before the gate goes on; the directory is synced when
the log is made. Each line names the SHA-384 of the line before it
(`prev`; the first names 96 zeros), so a line changed or removed breaks the
chain: `OpenLog` refuses such a log (`ErrChain`) and `VerifyLog` checks
one. A last line cut short by a crash is the one exception `OpenLog`
mends: it truncates the cut line and appends a `recovered` line, keeping
the day's spend; `VerifyLog` still reports the cut. After a failed write
nothing more is appended and every call is refused.

The day is the UTC day: spend and calls start again at 00:00 UTC. Both are
rebuilt from the log when it is opened: an allowed `createAction` reserves
its spend, and gives it back only when the wallet answered it in time with
an error of its own: a `*wallet.Error`, an error result frame, or an error
from a wallet wrapped with `Own`. `Own(w, before)` marks a `createAction`
error when `before` says the wallet returned it before broadcasting (for
the toolbox, `errors.Is` its `wdk.ErrNotEnoughFunds` or
`wdk.ErrUTXOContention`; with `before` nil, any error), and never one that
is or wraps a context error, `os.ErrDeadlineExceeded`, a `net.Error`,
`io.EOF` or `io.ErrUnexpectedEOF`. Everything else counts as spent: a
timeout, a cancellation, a transport or HTTP/2 stream failure, an answer
that does not decode, and a wallet client's own refusals such as
`jsonwallet`'s `ErrEmptyAnswer`, `ErrAnswerTooLarge` or `wirewallet`'s
`ErrRefused`.

`Log.Size` answers the log's size, for an alarm. `Log.Rotate` renames the
log to `<path>.<last seq>` (20 digits) and starts a new one whose first
line is a `checkpoint`: it carries the chain (its `prev` is the last line's
hash and its `seq` follows on) and the day's spend, calls and reserved
spends of the day (those of earlier days are dropped), so the new file
alone rebuilds the day, and the files read in order verify as one chain. A
checkpoint is trusted only as the first line of the file it is in, and
only by that file's reader: it states the chain and the day, it does not
prove them. To check a rotated log, verify the files in order, from the
first.

A rotation writes and syncs the checkpoint to `<path>.tmp`, renames the
log aside, renames `<path>.tmp` to the log and syncs the directory. A crash
before the first rename leaves the log as it was (`OpenLog` removes the
stray `.tmp`); one after it leaves `<path>.tmp` beside the rotated file,
and `OpenLog` puts it in place when it carries the newest rotated file's
chain on. A log missing or empty beside rotated files with no such
checkpoint is refused (`ErrRotation`). Any failure after the first rename
stops the log, so every call is refused until it is opened again. A
checkpoint over `MaxLine` is not written and the log is not rotated. Before
it puts `<path>.tmp` in place, `OpenLog` also checks that the checkpoint
carries at least the spend and calls of its day that the newest rotated
file shows.

On `ErrRotation` the gate does not start. The operator:

1. Stops anything else that may write the receipts directory, and keeps a
   copy of it as it is.
2. Verifies the rotated files in order (`VerifyLog` over them, first to
   last) and reads the last lines of the newest.
3. If `<path>.tmp` is there but refused, reads why: it is from another
   chain, or carries less than the newest file shows. Do not put it in
   place by hand.
4. Moves the newest rotated file back to `<path>` (`mv <path>.<seq>
   <path>`), removes any `<path>.tmp`, and starts the gate: it opens that
   file as the log, its chain and the day's spend intact, and the next
   rotation starts from it.

The receipt log is trusted as far as its directory is: the gate assumes
that only it writes there (mode 0700, owned by the gate's user). The chain
shows a line changed or removed in the middle of a file; it does not stop
someone who can write the directory from replacing whole files, and a
checkpoint states the day's spend, it does not prove it.

`Sessions` (`NewSessions(callers, limit, idle)`) is a session manager for
the authentication layer. It keeps a session, and a handshake's nonce,
only for an identity key `callers` lists (`ErrSessionCaller`). A BRC-103
initial request is not signed, so a new session is pending: it is
confirmed by the first message on it whose signature verified (go-sdk
claims the message's nonce only then), and ends after `PendingTTL` (30 s)
if none comes. Room is made only by ending pending sessions: one key holds
at most `MaxPendingPerIdentity` (2) pending, the oldest ending for a new
one, and past `limit` in all the oldest pending session anywhere ends. A
confirmed session is never ended for a new one: a key at
`MaxSessionsPerIdentity` (8) confirmed sessions, or a store full of
confirmed ones, refuses the handshake (`ErrSessionsFull`). Looked up by
identity key, a confirmed session is chosen over a pending one. Confirmed
sessions idle longer than `idle` end (`Sweep`). Someone who knows a listed
key but not its private half can keep that key's pending sessions busy,
and so delay the caller's next handshake, but cannot end its confirmed
session.

## Wallet over JSON: `jsonwallet`

`Dial(originator, base, timeout)` connects to a BRC-100 wallet over the JSON
form of its HTTP interface, which a desktop wallet application serves on
`http://127.0.0.1:3321` by default. `base` is held to the same loopback
rule as the wire, and a URL with a user name or a password is refused. The
originator is sent in two headers: `Originator` carries it as given, which
is what go-sdk's JSON client sends, and `Origin` carries it as a scheme and
host (`http://` is assumed for a bare name), which is what a wallet
application built for browsers reads. The originator argument of each call
is not used.

Three arguments are sent in the form a wallet that validates them takes,
where go-sdk's own encoding differs: `createAction.inputBEEF` as an array of
byte values, and `internalizeAction.labels` and `listOutputs.include` left
out when empty. A redirect is not followed. An answer over `MaxAnswer`
(64 MiB) is `ErrAnswerTooLarge`. A 200 answer that carries none of what the
call returns is `ErrEmptyAnswer` for `createAction`, `signAction`,
`internalizeAction` (which must answer `accepted: true`), `getPublicKey`,
`createHmac`, `createSignature` and `encrypt`.

`Open(originator, url, timeout)` is the one call an application makes for
its wallet URL setting:

| URL | Wallet |
|---|---|
| `json+http://127.0.0.1:3321` | a desktop wallet application, by `Dial` |
| `http://127.0.0.1:3301` | a service wallet on the wire, by `wirewallet.Dial` |
| `auth+https://host:port/?identity=…&key=…#pin` | a wallet on another machine behind its gate, by `wirewallet.DialAuthURL` |

## Context keys: `contextkey`

`Derive(ctx, wallet, originator, label)` answers the key of one context:
`Key.Public` is what a record names and `Key.Wallet` signs and derives
under it. The wallet argument needs `CreateHMAC` alone, so any
`wallet.Interface` serves. There is nothing to configure: the protocol, key
id, message and label grammar are fixed, in
[context-keys.md](context-keys.md). `From` takes a protocol, key id and
message for a key an application made this way before the package existed;
it refuses the fixed protocol and key id with a message that begins with the
fixed prefix, because that key is `Derive`'s. A `Key` printed or encoded as
JSON shows its label and public key and never its private half.

## References: `keyref`

| `Resolver` field | Default | |
|---|---|---|
| `Aliases` | none | the person's alias file as `Aliases(reader)` read it: one alias a line, then a key or a name |
| `Pins` | none | the person's pin file (`knownkeys.Load`); a pinned name is answered from it and its domain is not asked |
| `Names` | none: a name that is not pinned is `ErrNoNames` | what asks a name's domain; `Domain(nil)` is the library's, with the discovery policy of `resolve`; a client passed to `Domain` is used as given |
| `AlwaysAsk` | false | ask the domain even for a pinned name, and refuse an answer that differs from the pin (`ErrPinMismatch`); with `Names` unset a pinned name is `ErrNoNames` |

A name's domain is a domain name: an address (`alice@127.0.0.1`) is refused
by `Parse`. `Aliases` refuses a file over 1 MiB (`MaxAliasBytes`).

`Parse` reads a reference and asks nobody: 66 hexadecimal digits are a key,
text with an `@` is a name, anything else is an alias.

## Node API: `nodeapi`

### `nodeapi.RPC`

| Field | Default | |
|---|---|---|
| `URL` | none | the JSON-RPC endpoint, for example `http://node.example.com:21292/` |
| `User`, `Pass` | empty | basic authentication |
| `ID` | none; `Call` refuses an empty id with `ErrNoID` before sending | the JSON-RPC request id, sent verbatim; the application's to choose |
| `Client` | 60 s timeout, no proxy, TLS 1.2 minimum | long because `generatetoaddress` (coinbase: only on a regtest chain you run) mines inline; the lever for a slow node is the batch size |

### `nodeapi.Asset`

| Field | Default | |
|---|---|---|
| `Base` | none | the asset API root with no path suffix, for example `http://node.example.com:20090`; requests go to `<Base>/api/v1/...` |
| `Client` | 30 s timeout, no proxy, TLS 1.2 minimum | |

`WaitMined(ctx, asset, txid, poll)` polls every `poll`; 0 means 2 s.
`WaitSettled(ctx, asset, tx, poll)` is the same wait for a transaction the
caller holds, and returns a `*SpentError` (`ErrDoubleSpent`) as soon as the
node shows one of its inputs spent by another transaction (`Spender`,
`SpentElsewhere`, read from `/api/v1/utxos/<txid>/json`). Every
response body is bounded at 1 MiB, and a 429 from either API is retried after
200 ms, 1 s and 3 s. `ProofFor(raw, txid)` holds a supplied proof to the same
bound.

`Spender(ctx, txid, vout)` answers only on evidence. Every other answer is
an error wrapping `ErrSpendUnknown`, never `""`:

| The node's answer for the output | `Spender` |
|---|---|
| status `OK` | `""`, nil: unspent |
| status `SPENT` naming a spender | the spender's txid, nil |
| status `SPENT` naming no spender, or one that is not a txid | `ErrSpendUnknown` |
| status `NOT_FOUND`, which a node answers for an output it has pruned or could not read, as well as one it never stored | `ErrSpendUnknown` |
| status `IMMATURE`, `FROZEN`, `CONFLICTING`, `LOCKED`, empty, or any other, even with a spender named | `ErrSpendUnknown` |
| the output missing from the answer, or named twice | `ErrSpendUnknown` |
| a 404 for the transaction, which a node also answers for a fully spent transaction it has pruned | `ErrSpendUnknown`, and `IsHTTP(err, 404)` |
| an answer that does not decode, or is for another transaction, or a failed read | `ErrSpendUnknown` |

A caller that acts on "unspent", such as putting a coin back in a pool,
acts only on `""` with a nil error, and treats an error as undecided: it
changes nothing and asks again later. `SpentElsewhere` refuses only on a
`SPENT` naming another transaction and passes over every input `Spender`
cannot answer for, so its nil says no input is shown spent elsewhere, not
that every input is unspent.

### Chain views: `nodeapi` interfaces

What an application reads from the chain is four narrow views, each an
interface that `*nodeapi.Asset` (a node), `*nodeapi.WoC` (WhatsOnChain) and
`*nodeapi.Sources` satisfy:

| Interface | Method | Answers |
|---|---|---|
| `TxSource` | `TxRaw(ctx, txid)` | the raw transaction; not held is an error for which `IsNotFound` is true (`ErrTxNotFound`, or a 404) |
| `ProofSource` | `Proof(ctx, txid)` | the proof and height, or `ErrNotMined` (not mined, or not known); `*publish.Arcade` is one too, for what it was sent |
| `SpendSource` | `Spender(ctx, txid, vout)` | the spender, `""` and nil only for unspent, `ErrSpendUnknown` otherwise |
| `KnownSource` | `Known(ctx, txid)` | whether the source holds the transaction at all, mined or not; `*publish.Arcade` too |

`Chain` is `TxSource`, `ProofSource` and `SpendSource` together, the view
`producer.Payer.Chain` and `purse.Purse.Chain` take in place of `Asset`.
`SpentElsewhereIn(ctx, spends, tx)`, `WaitMinedOn(ctx, proofs, txid, poll)`
and `WaitSettledOn(ctx, proofs, spends, tx, poll)` are `SpentElsewhere`,
`WaitMined` and `WaitSettled` over any view. `Checked{Source, Headers}` is
a `ProofSource` whose every proof must name the txid and verify against the
caller's headers (`CheckProof`), or is refused as `ErrProofRefused`.

`ParseChain(spec, ChainOptions)` builds a `*Sources` from a specification,
in the style of `headers.Parse`: comma-separated backends, each optionally
qualified by the one method it serves (`tx=`, `proof=`, `spend=`,
`known=`).

| Specification | |
|---|---|
| `woc:main`, `woc:test` | WhatsOnChain, no node |
| `asset:http://node:8090` | a node for everything |
| `asset:http://node:8090,woc:main` | a node, WhatsOnChain for transactions and proofs the node lacks |
| `woc:test,spend=asset:http://node:8090` | WhatsOnChain, with a node's spend view |

Transactions and proofs are asked of every backend that serves them, in
order, since each answer is checked; "spent", "unspent" and "known" come
from one backend only, the first that serves them, so an absence answer is
never a fall-through. `ChainOptions.Headers` is required, and every proof
is wrapped in `Checked` against it. `ChainOptions.WoCKey` and `WoCRate` are
the WhatsOnChain API key and its rate; `Client` is every backend's HTTP
client.

### `nodeapi.WoC`

| Field | Default | |
|---|---|---|
| `Network` | none | `main` or `test` (`NewWoC` refuses anything else) |
| `Base` | `https://api.whatsonchain.com/v1/bsv/<Network>` | a mirror, or a test server |
| `Key` | none | sent as the `Authorization` header, as WhatsOnChain documents for an API key |
| `Rate` | `WoCFreeRate`, 3 a second | requests a second, shared by every call on the value; a 429 is retried after 200 ms, 1 s and 3 s (or `Retry-After`) |
| `MaxTx` | `guard.DefaultBound` | the largest transaction read |
| `Client` | 30 s timeout, no proxy | |

| Method | Endpoint | |
|---|---|---|
| `TxRaw` | `/tx/<txid>/hex` | must hash to the txid; a 404 is `ErrTxNotFound` |
| `TxBEEF` | `/tx/<txid>/beef` | served but undocumented; a 422 (it declines some unmined transactions) is `ErrNotMined`, a 404 or its 500 "No such mempool or blockchain transaction" is `ErrTxNotFound` |
| `Proof` | `/tx/<txid>/beef`, else `/tx/<txid>/proof/tsc` | the BEEF's proof; when that endpoint fails otherwise, the TSC proof converted to a BUMP (`TSCProof.MerklePath`) at the height `/block/<hash>/header` names |
| `Spender` | `/tx/<txid>/<vout>/spent` | 200 names the spender (mined or not); 404 is unspent, WhatsOnChain's "known but spent details are not found"; 400 is its "UTXO is unknown" (also its answer for an unspendable output) and is `ErrSpendUnknown`, never unspent |
| `Known` | `/tx/hash/<txid>` | 200 is known, 404 is not |

GorillaPool's ordinals `spends` endpoint answers an empty 200 for an
unspent output and for one that does not exist alike, so no backend here
reads it, and nothing reads it as evidence of "unspent".

## Publishing: `publish`

| Type and field | Default | |
|---|---|---|
| `TCPIngress.Addr` | none | `host:port` of a fabric ingress that takes a bare EF transaction stream |
| `TCPIngress.DialTimeout` | 5 s | |
| `TCPIngress.WriteTimeout` | 10 s | a context deadline overrides it |
| `RPCSettler.RPC` | none | a `*nodeapi.RPC`; the transaction goes as hex through `sendrawtransaction` |
| `Arcade.Base` | none | the ARC-compatible API base; requests go to `<Base>/tx`, `<Base>/tx/{txid}` and `<Base>/policy` |
| `Arcade.Key` | empty | sent as a bearer token when set |
| `Arcade.Client` | 30 s timeout, no proxy | |
| `Arcade.Verdict` | `DefaultVerdict` (15 s) | how long `Submit` waits for the network's verdict; no verdict inside it is not an error |
| `Arcade.Poll` | 1 s | interval between status checks while waiting |
| `Arcade.Note` | nil | receives lines a caller may show: a verdict that did not arrive, a backoff |
| `Arcade.Asset` | nil | the node arcade's acceptance is held to: an input it shows spent by another transaction is a refusal wrapping `nodeapi.ErrDoubleSpent`, whatever arcade answered |
| `Arcade.Spends` | nil | the same, from any spend view in `Asset`'s place (`nodeapi.WoC`, a `nodeapi.Sources`), so the accepted-but-spent case stays refused with no node |
| `Facade.Base` | none | the overlay host's root; the BEEF goes to `<Base>/submit` |
| `Facade.HTTP` | 30 s timeout, no proxy | |
| `Journal.Dir` | none | one `<seq>-<txid>.json` file per transition attempt, mode 0600, created on first write |

`Facade.Submit(ctx, topic, beef)` takes exactly one topic name per call. It
refuses a body without a BEEF marker (`ErrNotBEEF`) and a topic that is empty
or contains a comma, space, tab, CR or LF, both before sending anything.
The facade's answer is refused over 1 MiB; arcade's answers are read to at
most 64 KiB (submit) and 1 MiB (status) before they are parsed.

`Arcade.Proof(ctx, txid)` is arcade as a `nodeapi.ProofSource` for what it
was sent: the merkle path once mined, held to the BUMP guard, the txid and
the height arcade reports; not mined, or a transaction arcade does not hold
(`ErrArcadeUnknown`), is `nodeapi.ErrNotMined`, so a caller asks another
source; a refusal is `ErrArcadeRefused`. `Arcade.Known(ctx, txid)` is
arcade as a `nodeapi.KnownSource`.

`ParseSettler(spec, SettleOptions)` builds the settlement leg from a
specification, and returns the `*Arcade` when the leg is one:

| Specification | Leg |
|---|---|
| `arcade:main`, `arcade:test` | GorillaPool's public arcade, `ArcadeMainnet` (`https://arcade.gorillapool.io`) or `ArcadeTestnet` (`https://testnet.arcade.gorillapool.io`): the default broadcaster, no key |
| `arcade:https://host` | any arcade installation, your own included |
| `arc:https://host` | an ARC installation, opt-in: `/v1` is added to a URL with no path, so `arc:https://arc.gorillapool.io` and `arc:https://arc.taal.com` (which needs a `Key`) both work |
| `rpc:http://node:port` | a node's `sendrawtransaction` (`RPCSettler`) |
| `tcp:host:port` | a fabric ingress, bare EF, no answer (`TCPIngress`) |

`DefaultSettle(network)` is `arcade:main` or `arcade:test`; a regtest chain
has no default. `SettleOptions` carries what a specification does not:
`Key`, `RPCUser`, `RPCPass` and `RPCID`, `Client`, `Spends` and `Asset`
(the views arcade's verdict is held to), and `Note`.

## Producer: `producer`

### `producer.Payer`

| Field | Default | |
|---|---|---|
| `Pool` | none | the `*bwallet.Pool` every fee comes from and change returns to |
| `Tip` | 0 | the chain height coinbase maturity is judged at |
| `TipFunc` | nil | answers the tip in place of `Tip`, for an application that learns the height on one goroutine while its `Trees` take coins on others |
| `Keys` | none | every key the producer signs with, by identity key hex; a coin is spent by the key whose fund script locks it, and change to any of them is taken back |
| `KeyFor` | a lookup in `Keys` | the key of the identity that owns a received payment, for an application that words its own refusal |
| `Kept` | nil | the producer's `*producer.Kept`; needed once unproven change can be spent |
| `Allow` | none allowed | the kept transactions whose unproven change `Take` may spend when no proven coin is left |
| `Settler` | none | the settlement leg; `Settle` refuses without one |
| `Asset` | none | the node a proof is waited for from and where a coin's parent is fetched: with `Async`, any parent not held with its proof; otherwise one the pool holds no bytes of (a coinbase). With none, such a parent is a placeholder that signs but that `funding.BEEF` and `funding.KeepBEEF` refuse to write (`funding.ErrPlaceholder`) |
| `Chain` | none | a `nodeapi.Chain` asked everything `Asset` is asked, in its place: a chain view that needs no node (`nodeapi.ParseChain`, WhatsOnChain with every proof checked against the producer's headers). `Trees.Recover` asks it too |
| `Async` | false | settle on the leg's acceptance and collect the proof later |
| `Fees` | the zero policy | fees for what the Payer mints itself (a funding tree); `mint.DefaultFees` is the usual one, and zero pays no fee. A `feepolicy.Source` answers it per run for a live rate |
| `Timeout` | `DefaultTimeout` (10 min) | how long a wait for a proof lasts |
| `Poll` | `DefaultPoll` (5 s) | how often the wait asks |
| `Note` | discard | receives each progress line |

`Take` returns `*producer.NoCoinError` when the pool has no coin it may
spend (`Held` counts the transactions whose change is waiting for a proof,
`Minting` the trees minted ahead that still hold a coin, `Unsettled` the
trees minted ahead that reached the leg and were not proven in time; see
below) and `*producer.NoKeyError` for a coin none of the keys holds, so the
application can say what its users should do.

`Reserved(in)` answers the pool coin a take reserved for the fee input `in`,
exactly as the pool held it, until it is given back or settled: what an
application records beside the transaction the input pays for. A take may
answer a coin that was not in the pool when it was called (the change of a
tree minted ahead, collected while the take waited), so a snapshot of the
pool made before the take does not hold it.

#### A fee while a tree is minted ahead

A tree minted ahead (`Trees.Ahead`) takes its coin when the mint starts,
and its change reaches the pool only when the mint is collected. A wallet
with one coin has none in between. A take the pool cannot cover in that
time waits for the mint instead of failing:

| | |
|---|---|
| Which calls wait | `Payer.Take`, `Payer.TakeAtLeast`, and the tree `Trees.Spend` mints on demand, on any `Payer` over the same `*bwallet.Pool` the mint took its coin from |
| When | only when the pool has no coin for the take and a pool-paid mint ahead is uncollected; a take the pool can cover answers at once, as before |
| What they do | wait for the mint, collect it exactly as `Trees.Wait` does (its notes go to the `Note` of the `Trees`' `Payer`, its change into the pool, or its unspent coin back), and take again |
| For how long | until the mint ends, the context ends, or the `Timeout` of the `Payer` the take was called on has passed (`DefaultTimeout`, 10 min, when zero), whichever is first; several mints, by several `Trees` over one pool, are collected one at a time under that one bound, with a take after each |
| What never waits | a mint ahead looking for its own coin, which is skipped with a note and minted when needed; a tree paid through `Fund`, which takes no pool coin |

What the collected mint leaves decides the second take:

- a tree that settled with its proof leaves proven change, and the take is
  paid from it;
- with `Async` on the `Trees`' `Payer` the change is unproven until its
  block, so the take answers `*NoCoinError` with `Held` counting it, unless
  `Allow` lets it through: the wait for a block an application already
  handles;
- a mint that failed before the settlement leg returns its coin, and the
  take is paid from it; one that failed after it leaves nothing, and the
  take answers `*NoCoinError`;
- without `Async`, a tree that reached the leg and did not mine within the
  `Timeout` of the `Trees`' `Payer` may still mine, but its change is not in
  the pool: the take answers `*NoCoinError` with `Unsettled` counting it, and
  so does every later take over the pool in the process, until `Recover`
  settles the tree from its `Prepare` record;
- when the wait ends first, the mint is still in flight and the
  `*NoCoinError` counts it in `Minting`. A later take waits again.

The take collects the mint on the goroutine that called it, so every
`Payer` and `Trees` over one pool belongs to one goroutine, as the package
already requires of a `Payer` and its `Trees`. Collecting calls the `Note`
of the `Trees`' `Payer` and saves the pool, and nothing else of the
application's (no `TreeState`, no `Prepare`, no leg), and takes no coin
itself, so a take inside a `Spend`, or under a lock the application holds
around its own state, cannot wait on itself. An application that called
`Trees.Wait` before each fee to get this no longer needs to; `Wait` is
still how an ending run collects the mint.

#### A refusal for a coin already spent

A transaction whose fee coin another transaction has spent never mines,
and the coin must not go back to the pool, where it would be handed out
again to fail the next build. When the settlement leg refuses a transaction
at `Submit`, or the node's view refuses it afterwards (`producer.ErrRefused`
with `nodeapi.ErrDoubleSpent`), the coin is dropped, not returned, when
either:

- the refusal names another transaction as the coin's spender, a
  `*nodeapi.SpentError` for its outpoint, as `publish.Arcade` with `Asset`
  set answers; or
- `Payer.Asset`, when set, shows the coin spent by a transaction other than
  the one refused.

Dropped means forgotten by the `Payer` and taken out of the pool
(`bwallet.Pool.Remove`), with a note naming the spender. A refusal for any
other reason, a coin the node shows unspent or spent by the refused
transaction itself, and a coin the node cannot answer for
(`nodeapi.ErrSpendUnknown`) keep the coin as before: a coin is dropped only
on a spender named.

| Transaction | Where | The coin when it is not spent elsewhere |
|---|---|---|
| a funding tree `Trees.Spend` mints on demand | when `Spend` returns the refusal | back in the pool before `Spend` returns |
| a funding tree minted ahead | when the mint is collected (`Spend`, `Wait`, or a take that waits) | back in the pool at that collection |
| any transaction paid with `Take` | in `Payer.Settle`, `SettleAndWait` and `Await`, for each coin that `Payer`'s `Take` reserved and the transaction spends | still reserved, and returned by the caller's `GiveBack` |

A carrier pays no fee from the pool, since it spends a funding tree's
output, so it has no coin to settle here. A dropped tree's `Prepare` record
is left alone; `Recover` answers `CoinSpent` for it on the next start.

### `producer.Trees`

| Field | Default | |
|---|---|---|
| `Payer`, `State` | none | the Payer that pays for a tree, and the application's `TreeState` (`Current`, `Adopt`) |
| `Identity` | none | identity key hex whose key locks the tree; a current tree of another identity is replaced |
| `Count`, `Sats` | none | outputs in a new tree (at least; a larger spend gets a larger tree, up to `mint.MaxFundingOutputs`) and the value of each |
| `Funder` | empty | recorded in `funding.Tree.Funder` |
| `Lock`, `Change` | none | the funding lock and the change script, asked only when the pool pays |
| `Fund` | nil | mints and settles a tree some other way, such as a funding wallet |
| `DryRun` | false | build a pool-paid tree and record, settle and publish nothing |
| `Facade`, `Topic` | none | the object leg a new tree is published on |
| `Ahead` | 0, off | outputs left on the current tree at or below which the next tree is minted and settled in the background; see below |
| `Prepare` | nil, off | called with each pool-paid tree's record and fee coin before the tree reaches the settlement leg, so a run that stops before `Adopt` can be recovered; see below |
| `Displaced` | nil | called with a current tree that never mines, and the transaction that spent its fee input, when a spend replaces it; see below |

A current tree with no proof that this `Trees` did not adopt itself, such
as one an earlier version adopted under `Async` after it lost a double
spend, is checked once a run before a spend uses it. When the node shows
its fee input spent by another transaction and has no proof for it, the
tree never mines and its outputs do not exist: the spend reports it through
`Note` and `Displaced` and mints a new tree, as it does for a tree locked to
another identity. The application takes the displaced tree out of the trees
a sweep spends. An input the node cannot answer for is not evidence, and
the tree is used.

With `Ahead` above zero, and not `DryRun`, a spend that leaves the current
tree with `Ahead` outputs or fewer, counted across the current tree, the
trees held for a switch and the mints in flight, starts minting more trees
of `Count` outputs, up to eight in one spend, until more than `Ahead` are
ready; any number of mints are in flight at once, as many as the pool has
coins for. A pool-paid tree
takes a proven coin and is signed on the caller's goroutine, so the
reservation never races another `Take`; only the settlement, or `Fund` when
it is set, runs in the background, under the context of the `Spend` that
started it, so pass the producer's run context. `Wait` collects the result,
as every `Spend` also does without waiting: the held notes go to `Note`, the
change goes into the pool, and `Prepared` answers the tree's record. Until
then the coin the mint took is out of the pool, and a fee the pool cannot
pay meanwhile waits for the mint: see
[a fee while a tree is minted ahead](#a-fee-while-a-tree-is-minted-ahead).
When the current tree cannot cover a spend, `Spend` waits for a mint in flight
and switches to the tree minted ahead, which is adopted and then published
exactly as a new tree is; a mint that failed is reported, its unspent coin
goes back to the pool (or is dropped when another transaction spent it; see
[a refusal for a coin already spent](#a-refusal-for-a-coin-already-spent)),
and the tree is minted on demand. The tree minted ahead is in no state until the switch, so
a crash before it strands its funding outputs (its change is already in the
pool); an application that wants a sweep to take them records `Prepared` in
its own history.

#### `Prepare` and `Recover`

A tree's fee coin leaves the pool, which is saved without it, when the tree
is signed, and the tree is adopted only once it has settled; a tree minted
ahead is adopted later still, at the switch. A run that stops in between
leaves a tree that may be on the chain and that the state does not record:
the coin, the tree's change and its outputs are lost to the application.

With `Prepare` set, `Spend` calls it for every tree the pool pays for, once
the tree is signed and before it reaches the settlement leg, on the
goroutine that called `Spend`; for a tree minted ahead that is before the
background half starts. It receives:

- the tree's `funding.Tree` record: `Txid`, `RawHex`, `Count`, `Sats`,
  `IdentityKeyHex` and `Funder`, with no proof, height or kept BEEF yet;
- the fee coin, a `bwallet.Output`, as it was taken from the pool.

The application saves both in its state before it returns. An error aborts
the mint: the coin goes back to the pool and nothing reaches the leg. Its
`Adopt` drops the record of the tree it is given, in the same save. With
`Prepare` nil nothing changes. It is not called for a `DryRun`.

On the next start, before the first `Spend`, the application calls
`Recover(ctx, tree, coin)` for each record still in its state. `Recover`
asks the Payer's `Asset` whether the node serves the tree, then, when it
does, for the tree's proof, and then, for a tree with no proof, which
transaction spent the coin. A proof settles it: a mined tree is on the
chain whatever else the node shows. Without a proof the coin's spender
decides, whether or not the node serves the tree. `Recover` answers one of
four outcomes:

| Outcome | What the node showed | What `Recover` did | The application's record |
|---|---|---|---|
| `TreeAdopted` | the tree has a proof, or the coin is spent by the tree, or the node serves the tree and shows the coin unspent | took the fee coin out of the pool if it was there, took the proof as `Settle` would, took the tree's unspent change into the pool, adopted and published the tree | dropped by `Adopt` |
| `TreeHeld` | the same, while the current tree is locked to `Identity` and has outputs left | took the fee coin out of the pool if it was there, took the proof and the unspent change, and holds the tree behind any tree already held (`Held` answers them in order, `Prepared` the first) until a spend switches to it | kept until `Adopt` names its txid, so a later start recovers it again |
| `CoinReturned` | it does not know the tree, and the coin is unspent | put the coin back in the pool | keep it, and recover it again on the next start; see below |
| `CoinSpent` | the tree has no proof, and the coin is spent by another transaction, `Recovery.By`, whether or not the node serves the tree | took the coin out of the pool if it was there; adopted, held and published nothing | drop it |

An error with no outcome decides nothing about the tree: the node could not
answer, or the tree did not mine within `Timeout`. A status that is no
evidence (`nodeapi.ErrSpendUnknown`, such as `NOT_FOUND` for an output the
node has pruned) is such an error, for the fee coin and for the tree's
change alike: it never reads as unspent. The record stays and the
next start asks again. A node that serves an unproven tree and cannot say
who spent its coin is such an error with `Async`, so that no tree is adopted
without a proof or the node's word on its coin; without `Async` the wait
for the proof decides, and adopts only a tree that mines. The fee coin of a
tree the node knows is out of the
pool even then, since the node holds it spent. `Recover` may be repeated
for the same record: a coin the pool already holds is not added twice,
change the node shows spent is not taken, and a tree that is already the
current one, or already held, is answered `TreeAdopted` or `TreeHeld` with
nothing done.

Any number of trees are held. Each tree `Recover` finds on the chain while
the current tree has outputs left goes behind the ones already held, in the
order `Recover` was asked. When the current tree cannot cover a spend,
`Spend` switches to the first held tree that is large enough for it, which
is adopted and published at that switch; one too small keeps its place. So
a second record found on the chain strands nothing: the current tree is
spent first, then each held tree in turn. `Held` answers the held records
in order, and no tree is minted ahead while one is held.

A record also outlives a mint that failed after `Prepare`, where `Spend`
already put the coin back; `Recover` then answers `CoinReturned`, or
`CoinSpent` once the coin has paid for something else. Do not drop a record
on `Spend`'s error, which may come after the tree reached the leg.

#### A tree that lost a double spend

A node may go on serving a transaction that can no longer mine: one it
took, unmined, whose input another transaction then spent. A tree in that
state has no proof and never gets one, and the node's UTXO view names the
other transaction as the spender of its fee coin. `Recover` answers
`CoinSpent` for it, with that transaction in `Recovery.By`: the coin is
taken out of the pool, in memory and on disk, and nothing is adopted, held
or published. The answer is the same with `Async` and without, when the
coin is spent while `Recover` waits for the tree's proof, and on every
later `Recover`. The application drops the record, as for any `CoinSpent`.

Before v0.6.3 the node serving the tree was taken as the tree being on the
chain. Without `Async`, `Recover` then returned an error wrapping
`producer.ErrRefused` and `nodeapi.ErrDoubleSpent` with no outcome, on
every start, so an application that keeps its record on an error kept it
for ever. With `Async` the tree was adopted with no proof and no question
about its coin. An application that adopted such a tree under v0.6.2 holds
a current tree that never mines. A `producer.Collector` given the tree as a
`Pending` with its `RawHex` reports it through `Refused`.

#### A publish that fails after `Adopt`

`Adopt` is called before the tree is published, so that a crash after the
publish never leaves a tree on the plane that the state does not know. The
publish can therefore fail with the tree already adopted. `Spend` and
`Recover` then return a `*producer.PublishError`, which `errors.Is` matches
with `producer.ErrPublish`, which carries the adopted record in `Tree`, and
which unwraps to the cause. `Recover` returns it together with the
`TreeAdopted` outcome and `Recovery.Tree`; `Spend` returns it with no tree.
Either way the tree is the current tree and its `Prepare` record is
dropped, so nothing is left to mint, settle or recover. Only the publish is
repeated:

```go
got, err := trees.Recover(ctx, rec.Tree, rec.Coin)
if errors.Is(err, producer.ErrPublish) {
	err = trees.Publish(ctx, got.Tree)
}
```

`Publish(ctx, tree)` publishes a tree the state already holds, rebuilt from
its record, on `Facade` and `Topic`. It needs only the record, so an
application that cannot repeat the publish in the same run notes the tree
in its state and calls `Publish` on a later start. A host that already
holds the tree answers a duplicate, which is not an error. Calling `Spend`
or `Recover` again does not publish the tree: it is the current one by
then, and both answer it as it is. Any other error from `Spend` or
`Recover` leaves no tree adopted.

#### Keep a `CoinReturned` record

The node's view is a moment's view. A tree handed to the leg an instant
before the run stopped may not have reached the node when `Recover` asks,
and is answered `CoinReturned`, with the coin back in the pool. The tree can
still land afterwards, and then the pool holds a coin the tree has spent.

So keep a `CoinReturned` record until a later `Recover` answers `CoinSpent`
or `TreeAdopted` for it (a `TreeHeld` record is kept until `Adopt`, as
always), or until the application has itself spent the coin in a
transaction that mined. On the next start `Recover` asks again: if the tree
landed, it takes the spent coin out of the pool, takes the tree's change,
and adopts or holds the tree, and nothing is lost. A record whose coin
simply stays unspent is answered `CoinReturned` on each start and costs one
question to the node.

What remains uncovered:

- Between the start that answered `CoinReturned` and the next, the coin is
  in the pool. If the tree lands in that time and the coin is taken to pay
  for a transaction, that transaction is refused (`producer.ErrRefused`)
  and is built again. The refusal takes the spent coin out of the pool
  when the node shows the tree as its spender (see
  [a refusal for a coin already spent](#a-refusal-for-a-coin-already-spent)).
  No coin or tree is lost; if the refused transaction
  was a funding tree, its own record is answered `CoinSpent`.
- `CoinReturned` puts the coin back on every start the record is kept. If
  the application has since spent the coin in a transaction of its own, and
  that transaction reached the leg an instant before a stop, the node can
  show the coin unspent once more, and the coin goes back to the pool
  though it is spent. A transaction that then takes it is refused, or,
  reaching the node first, displaces the earlier one. That refusal takes
  the coin out again when the node names its spender by then, and
  otherwise the next `Recover` that answers `CoinSpent` does.
- An application that drops the record at `CoinReturned` is, for a tree
  that lands late, where it was without `Prepare`: the tree, its change and
  its outputs are lost to it, and the spent coin stays in its pool.
- A tree paid through `Fund` is not covered. A wallet that funds and
  broadcasts a tree itself does both inside one call, so `Prepare` has no
  moment before the broadcast to be called in, there is no pool coin to
  return, and `Recover` has no record to work from. A run that stops after
  `Fund` has broadcast and before `Adopt` leaves a tree only that wallet
  knows.

An application that restarts at once waits a moment before it recovers,
which makes the first two rarer.

### `producer.Collector` and `producer.Pending`

| Field | Default | |
|---|---|---|
| `Proofs` | nothing mined | `producer.Proofs{Arcade, Asset, Source, Spends, Tx}`: arcade first, when it is the settlement leg, then the node (or `Source` in its place, a chain view such as `nodeapi.ParseChain` builds); an unmined transaction one of whose inputs the node (or `Spends`) shows spent by another is refused (`OfTx`, or `Of` with `Tx`) |
| `Kept`, `Pool`, `Journal` | nil | the copy handed out gets the proof; held change is released; journal entries are stamped |
| `Facade`, `Topic` | nil | where a proven transaction is published again; nil publishes nothing |
| `Retry` | empty | ends the note about a proof that could not be published with how to send it again |
| `Save` | nil | saves the application's state after a proof is recorded |
| `Note` | discard | receives each line |
| `Pending.What`, `Txid`, `RawHex`, `BeefHex` | none | the kept transaction and how the lines name it |
| `Pending.Proven` | nil | records the proof in the application's state |
| `Pending.Stamp`, `Seq` | false | stamp the journal entry (Seq, Txid) mined |
| `Pending.Refused`, `Unbuilt` | a generic line | report a refusal, or a kept copy that does not rebuild, in the application's words |

## Chain tracker: `headers.Client`

`headers.New(spec)` takes a header source specification:

| Specification | Source | Reads |
|---|---|---|
| `woc:main`, `woc:test` | the public WhatsOnChain API | `/block/{h}/header`, `/chain/info` |
| `chaintracks:https://host/v2` | a chaintracks v2 service (status envelope) | `/header/height/{h}`, `/height` |
| `bhs:https://host:8080` | a [block-headers-service](https://github.com/bsv-blockchain/block-headers-service); `/api/v1` is added to a URL with no path | `/chain/header/byHeight?height={h}&count=1`, `/chain/tip/longest` |
| `arcade:https://host` | the chaintracks server an [arcade](https://github.com/bsv-blockchain/arcade) installation embeds, under `/chaintracks/v2` (bare values, no envelope) | `/header/height/{h}`, `/height` |
| `wallet:http://127.0.0.1:3321` | a BRC-100 wallet's HTTP interface: the headers the wallet itself follows. Each call is a POST that names the caller in `Originator` | `getHeaderForHeight`, `getHeight` |
| `https://host:port` | an [overlay-bridge](https://github.com/lightwebinc/overlay-bridge) header read API | `/v1/root/{h}`, `/v1/tip` |

`headers.NewSource(spec)` returns the parse error instead; `New` returns a
client that answers every call with it.

| Field | Default | |
|---|---|---|
| `Base` | from the specification | the source's base URL, with no path suffix |
| `Kind` | from the specification | `Native`, `WhatsOnChain`, `Chaintracks`, `BlockHeadersService`, `Arcade` or `Wallet` |
| `Network` | `main` for WhatsOnChain main, chaintracks, bhs, arcade and a wallet, `test` for WhatsOnChain test, none for a bridge | sets the proof-of-work floor; set `test` for a testnet chaintracks, bhs, arcade or wallet |
| `Token` | none | a bearer token sent on every request: a block-headers-service requires one unless its operator turned authentication off |
| `Originator` | `bcommon` | the name a wallet source is called under; an application sets its own |
| `MinDifficulty` | `MainnetMinDifficulty` (4e9) on `main`, none otherwise | overrides the floor |
| `HTTP` | a client with no proxy that keeps up to 64 idle connections per host | |
| `Timeout` | 10 s | used only when `HTTP` is nil |

A root answered for a height is reused for 10 minutes (at most 10,000
heights are kept); a height the source does not hold yet is asked again.
A bridge's kept root that does not match the one asked about is asked for
again, so a reorganized tip does not fail a good proof.

`Client.Follow(ctx, every, fn)` reports the source's tip as it stands and
then each time it changes, until `ctx` ends.

| Source | How a new tip is learned |
|---|---|
| a native source that serves `GET /v1/tip/stream` (a header daemon) | its stream of server-sent events, and an ask every interval |
| `chaintracks:` | its `GET /tip/stream`, and an ask every interval |
| every other kind, and a native source with no stream (404, 405 or 501) | an ask every interval |

An event is a reason to ask, never an answer: the height `fn` is given is
the one the source answered. `every` of zero is 30 s. A stream that ends is
opened again after 5 s, and one a source would not open is tried again
after a minute. The kept roots are dropped on any sign of a reorganization:
the height going back, the stream naming another block at a height it named
before or below it, or the source's own word; the sign is acted on before
the source is asked, so a failed ask does not lose it, and `fn` is then
called though the height is the same. A root asked for before a drop is not
kept after it. A failed ask is passed over and asked again; `CurrentHeight`
is the health check.

Answers are bounded at 1 MiB. Which header source a reader trusts is the
security decision behind every proof it checks. A bridge's `/v1` answers
carry no header fields and are taken as given, so point at one that received
its headers itself. An answer from any other kind is not taken as
given: every header is hashed, must carry the work its bits claim, and on
mainnet must claim at least the floor, so a source that lies has to mine a
block to do it. A header that fails is `ErrProofOfWork`, an error and never a
false answer. For the strongest check run your own block-headers-service, chaintracks or
node. block-headers-service's `merkleroot/verify` is never asked: it would
give up the proof-of-work check.

`Client.HeaderAt(ctx, height)` returns the checked header (hash, time,
merkle root): how an application with no node reads a block's hash or time
by height. A height the source does not hold is `ErrUnknownHeight`; a
bridge source carries no header fields and is an error.

## Hosts: `hostset.Client`

| Field | Default | |
|---|---|---|
| `Source` | `hostset.DNS{}` | where the hosts behind a base URL come from |
| `Policy` | `PolicyFirst` | `PolicyFirst` stops at the first success, `PolicyRandom` shuffles first, `PolicyAll` asks every host |
| `Quorum` | 1 (0 and 1 both mean one) | successful answers needed from distinct hosts, in policy order; more than the name resolves to is an error |
| `HTTP` | none | supplies TLS settings, the overall timeout and the redirect policy; its transport is cloned, never used directly |
| `Timeout` | 15 s | per attempt |
| `MaxBody` | `DefaultMaxBody` (64 MiB) | per response body |

Sources: `DNS{Resolver}` resolves the base URL's name to every A and AAAA
record (`Resolver` defaults to `net.DefaultResolver`, and an IP literal
yields itself); `Static{Bases}` is an explicit list, each dialed by its own
name. The client always disables keep-alives, takes no proxy, and, unless
`HTTP` sets its own, follows redirects only within the origin, at most five.

A failure under `PolicyFirst` is a connect error, a timeout, a body over the
bound or a 5xx; a 4xx is an answer.

## Lookup: `lookup.Query`

`Query(ctx, hs, base, q)` POSTs `q` to `<base>/lookup` on the hosts `hs`
selects. A nil `hs` is `&hostset.Client{}`: the DNS source and first
success. `Question.Service` names the lookup service and `Question.Query` is
marshalled as given. Only an `output-list` answer is accepted, and every host
asked must answer one.

## The deny file: `denylist.Open`

One file, one entry a line, `kind:value`; blank lines and everything from a
`#` on are skipped. Each program on a host opens the same file and names the
kinds it acts on.

| Kind | Value | Read by |
|---|---|---|
| `site` | a site's identifier (64 hexadecimal digits) or its bucket's name | web node, zone renderer |
| `host` | a front-door name, or an address | web node, zone renderer |
| `owner` | a compressed public key, 66 hexadecimal digits | web node, zone renderer, storage provider |
| `key` | the same entry as `owner` by its other name: a reader of either acts on both | web node, zone renderer, storage provider |
| `root` | an object's closure root, 64 hexadecimal digits | web node, storage provider |
| `sha256` | an object's content hash, 64 hexadecimal digits | web node, storage provider |
| `origin` | a zone origin's identifier, 64 hexadecimal digits | zone renderer |
| `domain` | a DNS name; it and every domain under it | zone renderer |
| `h` | the SHA-256 of any other entry's text (`kind:value`, lower case) | every reader |

| `Options` field | |
|---|---|
| `Acts` | the kinds this reader acts on (`h` among them to match hashed entries); empty is every kind. Entries of other kinds are passed over |
| `Check` | a further rule of the reader for an entry it acts on; an error makes the line a problem |

A line that is not an entry is a problem of the list (`Problems`, and
`Report` once for each load, with line numbers); every other line applies.
`Refresh` reads the file again when its time or size changed; a file that
cannot be read leaves the last list in force. A check takes its value in
any spelling an entry may have (upper case, a name's trailing dot, an
address in brackets or written long); a port is the caller's to take off.

## A bstore gateway: `bstoreclient.Config`

| Field | Default | |
|---|---|---|
| `Endpoint` | none | the gateway's base URL, no path: `https`, or `http` to a loopback host (`localhost`, `127.0.0.0/8`, `::1`), for example `https://gateway.example` |
| `AllowInsecure` | false | take plain `http` to a host that is not loopback: the body and a read's answer then travel in the clear |
| `Region` | `us-east-1` | the region the gateway's configuration names |
| `AccessKey` | none | an access key the gateway's operator configured; no `/`, `,` or space |
| `SecretKey` | none | its secret, `NewSecret(s)`, 16 to 256 characters; a `Secret` prints `[redacted]` under every verb, and is held behind a pointer, so a `Config` or `Client` printed by reflection shows no key either |
| `HTTP` | a client with a 1 min timeout | a copy of it is used with `CheckRedirect` set to `http.ErrUseLastResponse`: no redirect is followed |
| `Now` | `time.Now` | the clock requests are dated by; the gateway holds it within 15 minutes of its own |

`BucketName` turns a bucket identifier into its S3 name (`_` to `-`). A
bucket name must begin and end with a letter or a digit; a key has no
empty, `.` or `..` segment.
`Put` signs the body's SHA-256, so the gateway refuses a changed body.
`Get` takes a bound: an object over it is `ErrTooLarge`, by its declared
length before a byte is read, or as soon as more arrives. A 404 is
`ErrNotFound`; anything else is a `*StatusError`, whose `Temporary` is
true for a 503, a 429 and a 409 `OperationAborted`. What a gateway serves
is its word: hold the bytes to what you know of them.

## Engine topic asks: `engineask.Asker`

| Field | Default | |
|---|---|---|
| `URL` | none | the base URL of the overlay engine on the application's own host, `http` or `https`, for example `http://127.0.0.1:8280`; the route is `POST <URL>/admin/topics` |
| `ID` | none | names the ask, one path segment; asking again with it replaces the ask |
| `TTL` | `DefaultTTL` (10 min) | the ask's lifetime, at least a second; it is asked again at half of it |
| `Settings` | none | the list items asked for, by the engine setting they are appended to (`OVERLAY_TOPICS` and the lists of the module that carries them); at least one |
| `Client` | a client with a 10 s timeout | |
| `Logf` | none | told a change of outcome: the first success, and each refusal or failure that differs from the last |
| `OnResult` | none | told the outcome of every ask |

`Check` refuses a `URL`, `ID`, `Settings` or `TTL` outside these. `Ask`
sends the ask once; `Run` sends it at once and again at half the lifetime
until its context ends, a failed ask sooner (from 1 s, doubling to that
interval) and a refused one (`*Refused`: 400, 403, 404, 405, 413) at that
interval. Nothing is withdrawn when `Run` returns and nothing is kept on
disk: an application that stays stopped has its ask lapse. Which settings an
ask may append to, how many asks an engine keeps and the longest lifetime it
takes are the engine's own settings
([overlay-engine](https://github.com/lightwebinc/overlay-engine/blob/main/docs/configuration.md#topics-on-demand)).

## Discovery: `resolve`

`NewHTTPClient(timeout)` is the discovery policy in one client: system TLS
roots only, TLS 1.2 minimum, no proxy, redirects only within the origin (at
most five), and no connection to an address that is not public
(`ErrNotPublic`): loopback, private, link-local, unique local, shared and
the other special ranges, judged on the address connected to after name
resolution (`IsPublic`). A `timeout` of 0 or less means 15 s.
`Policy{Timeout, AllowPrivate}.Client()` is the same client with one
opt-out: `AllowPrivate: true` lets it reach addresses that are not public,
for a deployment whose domains are served inside a private network. `FetchManifest(ctx, c,
domain)` and `ResolveHandle(ctx, c, m, acct)` use `NewHTTPClient(0)` when `c`
is nil. Every answer is bounded at 256 KiB.

`FetchManifest` reads `https://<domain>/manifest.json` and nothing else.
`ResolveHandle` uses the resolve URL the manifest's `metanet.handles`
declares, or the well-known path `/.well-known/metanet-handles/resolve` at
the domain, and refuses a domain whose manifest has no `metanet.handles`
(`ErrNoHandles`) rather than probe. `ParseAcct` accepts `user@domain`,
`@user@domain` and `acct:user@domain`, and refuses a dotless ecosystem as an
alias.

## Pin file: `knownkeys`

| Parameter | |
|---|---|
| `path` | the application's; the library has no default location. `Load` of a missing file is an empty store |
| `header` | required by `Save`: one comment line naming the file and its version, such as `# example known_keys v1`, with no line break |

`Save` creates the directory at 0700 and writes the file at 0600 through a
synced temporary file and a rename. `Load` refuses a file that is group or
world writable (`ErrPermissions`) and a malformed line. The grammar, one
record per line in three forms (active, `@rotated-from`, `@retired`), is in
`knownkeys/testdata/known_keys.sample`.

## Verification: `verify`

`VerifyCarrier(ctx, items, want, what, spec, tracker)` needs every field of
`CarrierSpec`; a missing hook is `ERROR`, not a verdict.

| Field | |
|---|---|
| `Params` | the application's `carrier.Params`, with `ValidatePayload` set |
| `Classify` | the application's `carrier.Classify` |
| `IdentityOf` | returns the identity key bytes the payload names |
| `Expect` | the caller's own rules for the payload at the position asked for; a non-empty `Code` refuses before any header lookup |

`want` is the commitment asked for, in hash byte order, and `what` labels the
carrier in every reason. `Check(ctx, tx, tracker)` and `VerifyCarrier` both
refuse a nil `tracker` with `ErrNoTracker`.

## Parse guard: `guard`

`ParseBUMP(b, bound)`, `CheckBEEF(b, bound)`, `ParseBEEF(b, bound)`,
`ParseTransaction(b, bound)` and `RawTransaction(b, bound)` take the caller's
bound on the input's size, in bytes; a bound of zero or less admits nothing.
`nodeapi` uses its 1 MiB body bound for a proof and for a transaction. `verify.VerifyCarrier`, `funding.Rebuild` and
`producer.Payer` pass `DefaultBound`, 64 MiB, the bound `hostset` puts on a
whole lookup answer, and `purse.Check` passes it for a payment.
`chaintoken.ReadWire` passes the host's own BEEF bound. `ParsePubKey` and
`ParsePubKeyHex` take no setting.

Beyond the bytes, every walk holds what it admits to `guard.Limits`;
`CheckBEEFWithin`, `ParseBEEFWithin`, `ParseTransactionWithin` and
`ParseBUMPWithin` take a caller's in place of `DefaultLimits()`. A zero
field sets no limit beyond the bytes.

| Field | `DefaultLimits()` | |
|---|---|---|
| `Transactions` | 100,000 | transactions in one BEEF, txid-only entries included |
| `BUMPs` | 100,000 | BUMPs in one BEEF |
| `Inputs`, `Outputs` | 100,000 each | inputs and outputs of one transaction |
| `Script` | 16 MiB | the longest unlocking or locking script, and an Extended Format input's previous locking script |
| `BUMPBytes` | 8 MiB | the longest one BUMP's encoding; the only field `ParseBUMPWithin` applies |
| `Ancestry` | none | a transaction's ancestry counted by paths, for a caller that hands what it parsed to a walker that visits a transaction once per path. A BEEF whose ancestry is counted (one in which an unproven transaction has more than one input, or that holds more transactions than the limit) is also refused when it holds one transaction twice |

## Terminal text: `termsafe`

`Sanitize(s, Options{ANSI, ASCII})` bounds its output at `MaxLines` (200)
lines of `MaxCols` (512) columns. `ANSI` keeps color and weight sequences
and nothing else, and ends colored output with a reset; `ASCII` prints
every rune above 0x7E as `?`. `Validate(field, s)` and
`ValidateBounded(field, s)` refuse what `Sanitize` would strip, the second
within the same two bounds; every refusal matches `ErrUnsafe`.
`UTF8Locale(getenv)` reads `LC_ALL`, `LC_CTYPE` and `LANG` through the
lookup the application passes, so the package itself reads no environment.

## Renderer filter: `sanitize`

`Filter(s)` takes no setting: its four rules and its table are fixed, so
that every renderer that calls it, in Go or through the TypeScript
`filterText` and `filterBytes`, shows the same characters for the same
value. The table is Unicode 15.1's (`UnicodeVersion`), embedded in the
package and generated by `make vectors-update` from the data files under
`third_party/unicode/15.1`. It does not bound a value's length: a terminal
renderer passes what `Filter` returns through `termsafe.Sanitize`, which
bounds it, and a web renderer bounds what it shows itself and inserts the
text as text.

## Keyed values: `keyed`

`SealSegment(k, salt, plaintext)` takes a plaintext of 1 to
`keyed.MaxSegment` (1 MiB) bytes and returns it sealed as one segment, 16
bytes longer; `OpenSegment` refuses a ciphertext that cannot be one segment
(`ErrSegment`) and a tag that does not verify (`ErrTag`). The salt is
`keyed.SaltLen` (4) bytes, from `SampleSalt` or the caller's own CSPRNG,
fresh for each content key. The epoch wrap takes the application's domain
string as its first argument, never empty (`ErrDomain`), and the epoch's
symmetric key (`SymmetricKey` of the epoch key) rather than the epoch key
itself.

## Home lock: `homelock`

An application's home holds its identity, its coin and its record of what
it spent, in files written whole. `homelock.Lock(ctx, home, Options)` takes
the home for one process and returns the function that releases it. It does
not create the directory. Unix only (Linux, FreeBSD, macOS).

| Option | Default | Meaning |
|---|---|---|
| `Wait` | 0 | how long to wait for a home another process on this host holds; zero refuses at once |
| `TakeLease` | false | move the lease to this host whatever the lease file says. The application sets it only from an explicit option of its own (a flag, an environment variable), never by default |
| `Override` | none | how the user sets `TakeLease` in this application, for example `-take-lease`; a refusal names it |
| `HostID` | none | this host's identity for the lease, in place of both the machine identifier and the host name. For a host with no lasting identity of its own, above all a container: a value that stays the same across restarts. Hashed before it is written |

| Refusal | When |
|---|---|
| `ErrInUse` | another process on this host holds the home, once `Wait` has passed |
| the context's error (`context.Canceled`, `context.DeadlineExceeded`), wrapped | the context ended while waiting for a holder; it is not `ErrInUse` |
| `*LeaseError`, matching `ErrLeased` | the lease names another host (`Holder` is its lease), or the lease file cannot be read as a lease (`Unreadable` says why). The lock is released before it is returned |

The lock is two files in the home, both mode 0600:

| File | What it is |
|---|---|
| `lock` | the file an exclusive `flock` is taken on. The lock is the kernel's: it ends with the process, so a crash never leaves it held. It excludes every other process on the same host |
| `lease` | one line of JSON naming the host that uses the home. A `flock` does not reach across hosts on a network file system or a synchronized folder, so a process on another host cannot be seen; the lease is what refuses it |

The lease rules, applied once the `flock` is held:

| Lease file | Result |
|---|---|
| absent | written for this host |
| this host, this boot | left as it is, not written again |
| this host, another boot or a new host name | written again |
| another host | refused, naming that host and `Override` |
| not a lease (empty, cut short, a later version) | refused, naming `Override` |
| any, with `TakeLease` | written for this host |

The lease is written to a temporary file in the home, synced and renamed
over the old one, then read back. A temporary file a writer that died left
(`lease.tmp-*`) is removed by the next holder, while it holds the `flock`.

**The lease stays when the lock is released.** A lease that ended with
each command would refuse nothing between two commands, which is when a
second host is most likely to pick the home up. Moving a home to another
host is therefore an explicit act: stop using it on the first host, then
run one command with the application's take-lease option on the second.

**What the lease file holds.** `host` is the host's name as the host
reports it, in the clear, so that a refusal can say which host to look at.
`machine`, `boot` and `hostid` are 16 bytes of HMAC-SHA256, keyed with the
operating system's identifier or the application's `HostID`, over a label
fixed in this package; the values themselves are never written, and the
hashes say only "the same as before" or "not". `since` is when this host
took the home or last started.

| System | Machine identifier | Boot identifier |
|---|---|---|
| Linux | `/etc/machine-id`, else `/var/lib/dbus/machine-id` | `/proc/sys/kernel/random/boot_id` |
| FreeBSD | `kern.hostuuid` | `kern.boottime` |
| macOS | `kern.uuid` | `kern.boottime` |
| other Unix | none | none |

An empty machine identifier, and the `uninitialized` an image carries before
its first boot, are no identifier.

**Which lease is this host's.** The first row that applies decides:

| Case | The same host when |
|---|---|
| the lease or this host has a `HostID` | both have one and they are equal; nothing else is compared |
| both have a machine identifier | it is equal, **and** the host name or the boot is equal too |
| the lease's or this host's name is `localhost`, `localhost.localdomain` or empty | the boot is equal |
| otherwise | the host names are equal |

- Machines made from one image share a machine identifier until it is
  made again. Two of them have neither a name nor a boot in common, so a
  machine identifier alone never makes two hosts one. The cost is that a
  host renamed and restarted before its next command is refused once, and
  takes its lease back with the override.
- A lease with this host's name and another machine identity is refused,
  and the refusal says so (a reinstall, a clone, a container made again).
- Where neither side has a machine identifier and no `HostID` is given,
  the host name is the whole identity: two hosts with one name are one
  host to the lease. A name every host has is no identity at all, so such
  a host is refused its own lease after a restart; the refusal says to
  give the application a host id.

**Containers.** A container usually has no machine identifier, and its
host name is new each time it is made, so without a `HostID` a container
made again is refused the home it used before. An application that runs
in a container passes a `HostID` that stays the same across restarts (the
deployment's name for the instance) from an option of its own. A home
moves from no `HostID` to one, or from one to another, with the override,
once. Containers on one host share its kernel, so the `flock` already
excludes them from each other; the `HostID` must still differ between two
instances that are not meant to share a home.

**What the lease does not do.** It is a record, not an arbiter:

- Two hosts that take a home with no lease in the same moment can both
  succeed. On a shared file system the read-back refuses a host only when
  the other host's rename landed before it; on a tree that is copied
  between hosts it refuses neither.
- On a tree that is copied between hosts, the second host sees the first
  one's lease only once it has been copied.
- Machines cloned from one image that also share a host name, or a
  `HostID` given to two instances, read as one host.

`ReadLease(home)` reads the lease without taking anything, for a command
that reports on a home.
