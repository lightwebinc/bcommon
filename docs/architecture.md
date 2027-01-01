# Architecture

bcommon is a library, not a service: one Go module of small packages,
one TypeScript package, and no process of its own. Each package owns one part of what an
overlay application does when it publishes a committed record and when a
reader checks one, and none of them names an application. This page covers
how the packages are layered, what each one owns, the rules they share, and
how the Go and TypeScript halves are held to the same bytes.

## The shape of an application built on it

A **producer** writes a record in canonical CBOR and puts it in a carrier,
a transaction that is never mined and whose txid is the record's
commitment. A mined transaction, typically a state token the application
moves on each change, carries that commitment in a field. The producer pays
for carriers from a funding tree, a mined transaction of equal-valued outputs
set aside for them, and publishes each mined transaction on two legs: for
mining on the settlement leg, and as a BEEF to an overlay host on the object
leg.

A **reader** finds the producer's overlay host through the domain's
manifest, asks it a BRC-24 lookup question, and checks every answer itself:
the carrier's shape, its locking key against the identity it claims, its
field signature, its commitment against the one asked for, and its funding
parent against block headers the reader holds, never against a service it
would have to trust. It pins the identity key it saw.

```text
  producer                                   reader
  ────────                                   ──────
  cbor ─▶ store/commit (roots)               resolve ─▶ hostset ─▶ lookup
  pushdrop ─▶ carrier (payload lock)                         │
  mint, feepolicy ─▶ funding tree, token                     ▼
  bwallet / wirewallet (keys, coin)          verify ─▶ carrier, pushdrop
  nodeapi (node, WoC views) ─▶ guard         headers (chain tracker)
  publish: settlement leg │ object leg       knownkeys (pins)
  producer: fees, trees, kept, proofs        termsafe (what it prints)
```

## Package layers

The in-module import graph, from `go list` over the module's production
code (tests excluded). A package imports only packages on a lower layer,
beside the standard library and, where noted, go-sdk.

| Layer | Package | Imports from this module | Imports go-sdk |
|---|---|---|---|
| 0 | `cbor` | none | no |
| 0 | `commit` | none | no |
| 0 | `chirp` | none | yes |
| 0 | `headerwork` | none | yes |
| 0 | `sigbackend` | none | yes |
| 0 | `hostset` | none | no |
| 0 | `engineask` | none | no |
| 0 | `bstoreclient` | none | no |
| 0 | `resolve` | none | yes |
| 0 | `guard` | none | yes |
| 0 | `mint` | none | yes |
| 0 | `headers` | none | yes |
| 0 | `wirewallet` | none | yes |
| 0 | `goldentest` | none | yes |
| 0 | `termsafe` | none | no |
| 0 | `sanitize` | none | no |
| 0 | `homelock` | none | no |
| 0 | `keyed` | none | yes |
| 0 | `groupseal` | none | yes |
| 0 | `testchain` | none | yes |
| 0 | `module` | none | yes |
| 0 | `interestsig` | none | yes |
| 0 | `binding` | none | no |
| 1 | `jsonwallet` | `wirewallet` | yes |
| 1 | `walletgate` | `wirewallet` | yes |
| 1 | `store` | `cbor`, `commit` | no |
| 1 | `record` | `cbor` | no |
| 1 | `knownkeys` | `guard` | no |
| 1 | `denylist` | `guard` | no |
| 1 | `pushdrop` | `guard` | yes |
| 1 | `nodeapi` | `guard`, `headers` | yes |
| 1 | `feepolicy` | `mint` | no |
| 1 | `lookup` | `hostset` | no |
| 2 | `carrier` | `guard`, `mint`, `pushdrop` | yes |
| 2 | `bca` | `commit`, `guard`, `headers`, `headerwork`, `pushdrop` | yes |
| 2 | `chaintoken` | `guard`, `pushdrop` | yes |
| 3 | `funding` | `chaintoken`, `guard` | yes |
| 2 | `chainview` | `nodeapi` | yes |
| 2 | `publish` | `nodeapi` | yes |
| 2 | `heldpay` | `nodeapi` | yes |
| 2 | `keyref` | `guard`, `knownkeys`, `resolve` | yes |
| 3 | `unicast` | `publish` | no |
| 3 | `authz` | `cbor`, `chaintoken`, `guard`, `pushdrop`, `record` | yes |
| 3 | `replay` | `chaintoken`, `guard`, `module` | yes |
| 3 | `verify` | `carrier`, `guard` | yes |
| 3 | `acceptance` | `chainview`, `nodeapi`, `publish` | yes |
| 4 | `bwallet` | `funding`, `guard`, `nodeapi`, `pushdrop` | yes |
| 4 | `postage` | `carrier`, `guard`, `pushdrop`, `verify` | yes |
| 5 | `door` | `postage`, `verify` | yes |
| 5 | `chaincfg` | `bwallet`, `feepolicy`, `headers`, `mint`, `nodeapi`, `publish` | yes |
| 5 | `race` | `bwallet`, `mint` | yes |
| 5 | `contextkey` | `bwallet` | yes |
| 6 | `principal` | `contextkey` | yes |
| 3 | `boxrec` | `carrier`, `cbor`, `guard`, `pushdrop`, `record` | yes |
| 5 | `producer` | `bwallet`, `chaintoken`, `funding`, `guard`, `mint`, `nodeapi`, `publish` | yes |
| 6 | `purse` | `bwallet`, `chainview`, `funding`, `guard`, `mint`, `nodeapi`, `producer`, `publish`, `termsafe` | yes |
| 8 | `hoststamp` | `bwallet`, `carrier`, `funding`, `guard`, `mint`, `nodeapi`, `postage`, `producer`, `publish`, `unicast`, `walletsheet` | yes |
| 7 | `walletsheet` | `funding`, `guard`, `mint`, `nodeapi`, `purse` | yes |
| 7 | `payee` | `guard`, `purse`, `termsafe` | yes |
| 7 | `walletfund` | `bwallet`, `guard`, `headers`, `nodeapi`, `purse` | yes |
| 8 | `payeecmd` | `payee` | no |
| 8 | `termsroute` | `acceptance`, `guard`, `module`, `nodeapi`, `payee`, `publish` | yes |

Every edge inside the module:

```text
  termsroute ▶ acceptance, guard, module, nodeapi, payee, publish
  payeecmd ──▶ payee
  payee    ──▶ purse, guard, termsafe
  walletsheet ▶ purse, funding, guard, mint, nodeapi
  walletfund ▶ purse, bwallet, guard, headers, nodeapi
  hoststamp ─▶ bwallet, carrier, funding, guard, mint, nodeapi, postage,
               producer, publish, unicast, walletsheet
  chaincfg ──▶ bwallet, feepolicy, headers, mint, nodeapi, publish
  door     ──▶ postage, verify
  postage  ──▶ carrier, guard, pushdrop, verify
  purse    ──▶ producer, bwallet, chainview, funding, guard, mint, nodeapi,
               publish, termsafe
  producer ──▶ bwallet, chaintoken, funding, guard, mint, nodeapi, publish
  race     ──▶ bwallet, mint
  verify   ──▶ carrier ──▶ pushdrop ──▶ guard
  chaintoken ▶ pushdrop, guard
  authz    ──▶ cbor, chaintoken, guard, pushdrop, record
  replay   ──▶ chaintoken, guard, module
  acceptance ▶ chainview, nodeapi, publish
  chainview ─▶ nodeapi
  verify   ──▶ guard
  carrier  ──▶ guard, mint
  bwallet  ──▶ pushdrop
  bwallet  ──▶ nodeapi ──▶ guard, headers
  bwallet  ──▶ guard
  bwallet  ──▶ funding
  feepolicy ─▶ mint
  funding  ──▶ chaintoken, guard
  knownkeys ─▶ guard
  keyref ─▶ guard, knownkeys, resolve
  contextkey ▶ bwallet
  principal ─▶ contextkey
  boxrec   ──▶ carrier, cbor, guard, pushdrop, record
  jsonwallet ▶ wirewallet
  walletgate ▶ wirewallet
  publish  ──▶ nodeapi
  unicast  ──▶ publish
  heldpay  ──▶ nodeapi
  store    ──▶ cbor, commit
  record   ──▶ cbor
  lookup   ──▶ hostset
```

The graph is shallow on purpose. `mint` takes every lock script and every
unlocker as a parameter, so it needs neither `pushdrop` nor `carrier`, and
`producer` takes the funding lock the same way, so it needs neither either.
`termsafe`, `sanitize` and `homelock` import only the standard library. `record` reads bytes and
needs no SDK. `keyed`, `groupseal` and `testchain` stand on go-sdk alone: the stand-in
chain serves the wire formats the clients read without importing a client,
so a test of a client is a test against something it shares no code with.
`TestLayers` holds `record`, `keyed`, `groupseal`, `chaintoken`, `chainview`, `acceptance`,
`testchain`, `sanitize`, `payee`, `payeecmd`, `unicast`, `heldpay`, `resolve`, `commit`, `chirp`, `feepolicy` and `homelock` to these edges, tests included.
`hostset` repeats `resolve`'s same-origin redirect rule rather than importing
it, so that neither package depends on the other. `headers` speaks the
overlay bridge's header API over HTTP and imports nothing from the bridge.
The root package, `github.com/lightwebinc/bcommon`, holds documentation and
the boundary tests, and no code.

To list the edges from the code:

```bash
GOWORK=off go list -f '{{$p := .ImportPath}}{{range .Imports}}{{$p}} {{.}}{{"\n"}}{{end}}' ./... \
  | grep ' github.com/lightwebinc/bcommon/' | sed 's#github.com/lightwebinc/bcommon/##g'
```

## What each package owns

### Record format

- **`cbor`** owns the bytes a record is written in: the RFC 8949 subset a
  record needs, under the core deterministic rules, enforced on both sides.
  The encoder only writes canonical bytes, and the decoder refuses anything
  it would not have written, so one value has exactly one encoding a reader
  accepts. Floats, tags, indefinite lengths and nesting past `MaxDepth` (16)
  are refused.
- **`commit`** owns the RFC 6962 Merkle Tree Hash, inclusion paths and their
  verification. The `0x00` leaf and `0x01` interior prefixes keep a leaf and
  a subtree from ever being passed off as each other. Leaves are 32-byte
  commitments (`Root`, `Prove`, `Verify`) or byte strings of any length
  (`HashLeaf`, `RootOfBytes`, `ProveBytes`, `VerifyBytes`); `Builder` and
  `SegmentWriter` compute a root over leaves or content that arrive as a
  stream; `RootOfSubtrees` and `ProveSubtrees` compose per-block subtree
  roots into the whole tree when every block but the last holds the same
  power of two of leaves, and `SegmentRoots` does the same for per-block
  `SegmentRoot`s set in any order from several goroutines; `PathLen` and
  `VerifyAt` check a compact path, its hashes alone, whose sides follow from the index and the leaf count
  (RFC 9162 section 2.1.3.2), and `RootAt` answers the root it reproduces, for a
  verifier that commits the root into something larger rather than compare it. Indices there are 64-bit, so a tree of more
  than 2^31 leaves is described on 32-bit platforms too.
- **`chirp`** owns CHIRP (BRC-167) version 1 and chunking profile 1: the
  root and branch node encodings (the decoder refuses everything the BRC
  says a consumer rejects, and the encoder refuses what the decoder would),
  profile 1's canonical construction (`Build`, `BuildTree`, the streaming
  `Chunker`, and `BuildParallel` and `ParallelChunker`, which hash the
  blobs on several cores and the content on one more, and return the same
  bytes), `Verify`, which fetches a closure object by object, hashing
  each before reading it, under a reference bound, and checks content hash
  and canonical construction, `Incremental`, which runs Verify's walk as
  the pieces arrive (each hashed on the goroutine that brings it, the walk
  waiting where Verify would report missing, so the first refusal it
  reports is Verify's; `AddHashed` takes a hash the caller already
  computed, trusted for a blob only, whose bytes the content hash still
  binds, while a root or branch is always hashed again), and the UHRP object identifier and CHIRP URL
  of a hash. It takes go-sdk only for Base58. Minor versions above 0 are
  refused rather than read as 1.0.
- **`store`** owns how a record commits to a set of other records: the refs
  entry (name, root, count, optional head), the manifest that lists a
  store's members, and `store.Root`, the one rule that computes a store's
  root. A one-member store is its own head and its root is the leaf hash of
  that member; any other store's root is over its members' commitments in
  manifest order. An entry carrying a member this version does not define is
  kept verbatim and makes that one store unreadable, never the whole record.

- **`record`** owns the bounded, ordered reading of one application
  record: a canonical CBOR map with unsigned-integer keys, whose key 0 is
  the record's magic and whose keys above the last one a version defines are
  preserved and ignored. A record is refused for the first rule it breaks,
  in one order: the bound, before anything is decoded; one canonical CBOR
  map; at most `MaxKeys` (64) entries; unsigned-integer keys; the magic;
  then each defined key as the application reads it (missing, type, range
  or list). `Reason` gives each refusal the fixed label a host counts it
  by. `Claims` is the first look a classifier takes: a map head, key 0 and
  the magic, and nothing else. The application supplies the bound, the last
  defined key and the magic, and reads its own fields.
- **`authz`** owns the record of one authorization decision: a `Receipt`
  naming the subject, the organization token `seq` the decision rested on,
  the grants and policy records it was decided against, and the answer,
  signed by the service that gave it (`Sign`, `Signed.Verify`) under the
  library's own `[1, "authz decision"]` protocol, key id `receipt`, record
  magic `azr` `0x01`. The decision itself is the application's; a receipt is
  evidence of it, never authority.

- **`boxrec`** owns bbox's message contract (bbox `docs/spec.md`): the
  envelope and receipt records, the BRC-169 envelope a record's content is,
  sealed to the recipient under BRC-78 (`SealEnvelope`) and opened by the
  recipient (`Open`), the plaintext and its payment member
  (`Payment.Object`, `ParsePlaintext`, `CheckPayment`), the office and box
  grammars (`NewOffice`), a host's admission of a carrier (`Admit`) and the
  lookup question classes. It is the one package that carries an
  application's own registry values (bbox's, [registry.md](registry.md)):
  it is here so that another application (bfinger's pay notice and private
  store handoff) writes to a bbox office with go-sdk and this module alone,
  and it is the same code bbox runs. bbox's generator owns the golden
  vectors; a copy of the generator and of bbox's vector files
  (`boxrec/internal/vectors`, `boxrec/testdata/vectors`) regenerates them
  from this package and compares them byte for byte, so a change here that
  would break bbox's frozen contract fails here first.

### Keys and outputs

- **`pushdrop`** owns the BRC-42/43 derivation every output is locked under
  (counterparty Anyone, forSelf true on the producer's side), the tagged
  PushDrop lock and its unlocker, and the decoding a reader runs. A reader
  holding only the identity key recomputes the locking key with
  `ExpectedLockingKey` and checks the embedded field signature.
  `ExpectedLockingKey` gives go-sdk's key without go-sdk's first step: the
  anyone root key is the scalar 1, so the shared secret is the identity key
  itself, and the SDK's general multiplication by 1 (about two thirds of a
  derivation) is skipped; the rest is the SDK's own arithmetic, and anything
  but a canonical key goes to the SDK.
  `CheckCanonical` takes a lock only as the one script the template writes
  for its key and fields, every push minimal and the key in its canonical
  encoding, and `DecodeTagged` applies it. A host that must decide on raw
  script bytes has the same rule in three steps: `FirstPush` reads the one
  push a classifier needs, `Fields` reads the pushes leniently, and
  `Script` rebuilds the one canonical script from them, to be compared byte
  for byte with what was read. `Loose` is what go-sdk's decoder read of a
  script through v1.7.6, for a reader that must learn whose a script is
  before `CheckCanonical` refuses it: from v1.7.7 the SDK reads nothing of
  a script whose key has x at or above the field prime, and such a script
  of the reader's own is to be refused, not skipped as somebody else's.
- **`carrier`** owns the carrier transaction: one input spending a funding
  output, one signed PushDrop record output carrying the payload, nLockTime
  4102444800 (2100-01-01) with a non-final input so it cannot be mined, and
  zero fee. It also owns the funding-output lock (`<key> OP_CHECKSIG <tag>
  OP_DROP`), its decode, the kill-switch `Sweep`, and `Validate`, whose check
  order is part of the contract: the payload's rules, then unmineability,
  then the canonical unlocking script, then the lock derivation, then the
  signature. `MintOnce` signs the carrier `Mint` signs from a payload given
  in parts, and `Once.AppendTx` writes it into the caller's buffer with
  the body copied once. `Decode` and
  `DecodeFunding` take a lock only in its canonical encoding, and `Validate`
  parses the identity key with `guard.ParsePubKey`.
  It owns a stamp's refund too, signed before the stamp is used:
  `RefundTerms` (the form, the height up to and including which no block takes it, and
  the outputs it pays), `Sign` and `Check`, and `BuildRefund`, which puts
  stored refunds into one transaction with a fee coin. A `Refund` is an
  output number and a signature and nothing else: the checker rebuilds the
  signed bytes from its own terms, so there is no claim to believe.

- **`chaintoken`** owns the BEEF a host admits a mined chain token in, and
  the token's own output. A chain token is a mined PushDrop output that the
  next token spends; a host reads the predecessor from the parent the
  submission's BEEF carries, never from what the topic holds, so a verdict
  depends on the submission's bytes and the host's headers alone. `ReadWire`
  reads a BEEF exactly as declared on the wire, before any parser merges two
  proofs of one block or collapses a transaction listed twice, so a rule
  counts what was sent. `MinimalPath` and `MergedPath` hold a Merkle path to
  exactly the leaves a proof needs. `Wire.Token`, `Wire.Carrier` and
  `Wire.Alone` are the three shapes: a token with its parent, a carrier
  with its funding tree, and a mined transaction alone. `TokenBEEF`
  assembles the first from a stored token and its parent, which is how a
  replayer brings a chain to another host. `ReadOutput`, `Output.LockedTo`
  and `Output.SignedBy` read a token output and hold it to the canonical
  script and a strict field signature (`CheckDER`, `VerifyField`), and
  `Spends` lists what a token spends of its parent. `Mined` answers
  whether a transaction's proof verifies against the host's headers, and
  `MinedCheck` keeps a header source that did not answer apart from a proof
  that fails. The application
  supplies its tags, its record codec, its derivation and its transition
  rules; the package decides no admission.
- **`keyed`** owns the part of BRC-369 keyed content that every
  application keyed under a random scalar shares: the content key
  (`SampleKey`, `CheckScalar`), its symmetric key and its commitment
  (BRC-369 sections 2.1 and 2.2), the check a holder runs on a key it has
  just unwrapped (`CheckOpened`: 32 bytes, a scalar, the committed one, in
  that order), and BRC-2's symmetric form (`SymmetricSeal`,
  `SymmetricOpen`), in which a key is wrapped and a certificate field is
  encrypted. It also owns one BRC-369 section 2.3 segment (`SealSegment`,
  `OpenSegment`: AES-256-GCM under the symmetric key with the IV
  `salt || 0^8`, the tag after), and the wrap of a content key for the
  members of one group epoch (`EpochWrapKey`, `WrapToEpoch`,
  `UnwrapFromEpoch`): BRC-2's symmetric form under
  `SHA-256(domain || epoch symmetric key || content id)`, the domain string
  the application's own, so that two applications using one epoch key never
  share a wrapping key. What a key encrypts, who it is released to and how
  a release is framed are the application's.

### Producer

- **`mint`** owns the mined transactions: a state-token transition, a
  funding tree and a payment, with a fee loop that signs to measure the size
  and rebuilds at the rate until the fee covers it. It holds no key material:
  every input arrives with the template that signs it. A fee rate is
  `Rate{Sats, Bytes}` exactly as miners publish it, computed in integer
  arithmetic with no float; the fee policy (`Fees`) adds a floor, a
  change-drop threshold (`Dust`), a rate cap (`MaxRate`) and a per-transaction
  ceiling (`Max`) that refuses rather than pays.
- **`feepolicy`** owns where the fee rate comes from: a static policy, or the
  policy a broadcaster publishes at `/v1/policy`, cached, held to minimum
  and maximum rates (the endpoint is unsigned, so its worst case is
  bounded), and degrading to the last good answer and then to the static
  rate. It does the I/O so that `mint` stays pure.
- **`funding`** owns the state an application keeps about its funding tree
  between runs (`Tree`, whose JSON form is part of the application's state
  file) and the BEEF it keeps for a transaction published before it mined.
- **`bwallet`** owns an embedded BRC-100 wallet backend (an identity file
  and a coin pool, both written atomically at mode 0600), a `Signer` that
  signs through any `wallet.Interface`, BRC-29 payment derivations, and
  coinbase funding (coinbase: only on a regtest chain you run, development
  and tests). On mainnet and testnet the pool is funded from a payment the
  user sends to the fund address, checked by `ImportBEEF` (the BEEF the
  user's wallet hands over, mined or with every parent proven) or
  `ImportTxid` (fetched from a chain view, mined) and added with
  `Pool.Add`. Every method it
  does not implement returns `ErrNotSupported` rather than `nil, nil`.
- **`wirewallet`** owns the wallet wire: a client for a BRC-100 wallet on
  the loopback interface only, and a handler that serves any
  `wallet.Interface` over the wire. Past loopback it owns the client of a
  wallet's gate (`DialAuth`): TLS 1.3 on P-384 with the gate's key pinned,
  and BRC-103 mutual authentication over BRC-104 inside it, built on
  go-sdk's `auth.Peer` with the wallet's identity key named before the
  handshake. It does not use `authhttp.AuthFetch`, which falls back to
  plain HTTP when a handshake fails and pays a 402 from the caller's
  wallet.
- **`walletgate`** owns what a gate decides about each call: the
  permissions the call asks (from its BRC-43 terms), the `Decider` that
  grants them, each caller's limits (spend with an estimated fee, calls a
  day, action size), the receipt log with its refusal counts, recovery and
  rotation, and a bounded session manager. It takes the caller's identity from the authentication layer in
  front of it and serves no TLS and no BRC-104 itself: an application
  (bfinger's `walletd`) puts go-bsv-middleware's auth middleware in front,
  which this module cannot depend on.
- **`jsonwallet`** owns the other way to a wallet: the JSON form of the
  BRC-100 HTTP interface, which a desktop wallet application serves. The
  client is go-sdk's; the package adds `wallet.Interface`'s method set, the
  loopback rule, and `Open`, which reads a `json+http` URL as JSON and a
  plain one as the wire, and an `auth+https` one as a wallet's gate.
- **`contextkey`** owns the key of one context: one HMAC from the wallet
  under a frozen protocol and label grammar
  ([context-keys.md](context-keys.md)), taken as a private key and held in
  memory behind a `bwallet.Embedded` that has no coin. `From` reproduces a
  key an application made the same way under its own names.
- **`nodeapi`** owns the chain views an application reads, as narrow
  interfaces (`TxSource`, `ProofSource`, `SpendSource`, `KnownSource`,
  `Chain`), and the backends behind them: a Teranode JSON-RPC and asset API
  client (`RPC`, `Asset`: mining, direct submission, placement and proofs),
  WhatsOnChain (`WoC`), and `Sources`, a backend per method built from a
  specification (`ParseChain`). Presence answers are checked (a transaction
  must hash to its txid, a proof must name it and verify against the
  caller's headers through `Checked`); absence answers ("unspent", "not
  known", "not mined") come from one backend that tells "unknown" from
  "unspent", never from a fall-through. Every body is bounded before it is
  parsed.
- **`publish`** owns the two submission legs, which never share a
  connection. The settlement leg (`TCPIngress`, `RPCSettler`, `Arcade`) only
  ever takes a `*transaction.Transaction`; the object leg (`Facade`) only
  ever takes a BEEF, and refuses anything else before sending. No exported
  function takes both, and a test walks the package's exported declarations
  to hold that. It also owns the per-transition `Journal` and the
  settlement specification (`ParseSettler`), whose default is a public
  arcade (`arcade:main`, `arcade:test`); ARC, a self-hosted arcade and a
  node are the opt-in alternatives. `Arcade` is also a proof source for
  what it was sent, and its verdict is held to a spend view (a node, or
  WhatsOnChain) because arcade has accepted a transaction whose input was
  already spent.
- **`unicast`** owns publishing with no plane: a `Set` submits each object
  to every host on its own through the publish leg's facade, retries each
  host on its own, counts it against a quorum (per object or the set's),
  keeps per-host tallies, and, given a `Confirm`, counts an answer that
  admitted nothing only when a lookup at that host answers the object.
  `Set.Facade` fans one facade's submits out to every host for code that
  publishes through one (`producer.Trees`); `Kept` is a facade that sends
  nothing, for funding trees that are never published on their own.
- **`producer`** owns the orchestration around those builders that every
  producer runs the same way. `Payer` takes a fee input from the coin pool,
  signed by the key its coin is locked to and large enough to pay (never
  under the fee floor, and `TakeAtLeast` for a known amount), gives it back
  when a transaction is not sent, takes change back into the pool (holding change from an
  unmined transaction back until its proof arrives), and settles: waiting
  for a proof, or with `Async` returning once the leg has accepted the
  transaction. `Kept` makes every use of one kept transaction the same
  object, so no BEEF merges two copies of it. `Trees` is the funding-tree
  lifecycle: spend from the current tree while it has the outputs, otherwise
  mint, settle, record (through the application's `TreeState`) and publish
  the next one, sized to the spend. A tree's fee coin is back in the pool
  before any failure short of the settlement leg returns, and is released,
  never returned, once the tree is on the leg. With `Ahead`, it mints and settles the
  next tree in the background once a spend leaves the current one low, so
  a producer whose trees must mine before they are published does not wait
  for a block when the current tree runs out; the tree minted ahead is
  adopted and published only when a spend switches to it. Between the
  moment a tree's fee coin leaves the pool and the moment the tree is
  adopted, a run that stops leaves a tree that may be on the chain and that
  no state records, and a pool saved without the coin. `Prepare`, when set,
  closes that gap: it is called on the caller's goroutine with the tree's
  record and its fee coin once the tree is signed and before it reaches the
  settlement leg (for a tree minted ahead, before its background half), the
  application saves both, and its error aborts the mint with the coin back
  in the pool. On the next start `Recover` asks the node what became of each
  record: a tree that has a proof, or whose coin the node shows spent by it,
  is adopted and published, or held, behind
  any tree already held, while the current tree still has outputs, with its
  spent fee coin taken out of the pool and whatever of its change is unspent
  taken in; a tree the node does not know, whose coin is unspent, has not
  reached the chain, and the coin goes back to the pool, with the record
  kept for the next start in case the tree lands late; a tree with no proof
  whose coin another transaction spent is adopted nowhere, served by the
  node or not, and its coin leaves the pool. A publish that fails
  once `Adopt` has the tree is a `*PublishError` (`ErrPublish`), from
  `Spend` and `Recover` alike, and `Publish` repeats the publish alone. A
  tree paid through `Fund` cannot be covered: the wallet
  behind it chooses the coins, signs and broadcasts in one call, so there is
  no moment before the broadcast to record it in and no pool coin to
  return. `Proofs` asks arcade, then the node,
  whether a transaction mined, holding arcade's proof to the node's checks
  and arcade's acceptance to the node's view of the inputs (an input spent
  by another transaction is a refusal, since arcade can accept a double
  spend),
  and `Collector` collects every proof still owed, records it, publishes
  the proven transaction again so every host upgrades its copy, stamps the
  journal and releases held change. The application keeps its own state and
  its own words: the library reaches the state through `TreeState`,
  `Kept.Load` and `Pending`'s callbacks, reports progress through a `Note`
  function, and returns the refusals an application may word itself as
  typed errors (`NoCoinError`, `NoKeyError`) or through `Pending`'s hooks.
- **`chainview`** owns the answer to whether a transaction can still mine,
  from the network's own words and the node's view of outputs:
  `RefusedAnswer` reads a settlement leg's error as the network's
  definitive refusal or as transient, and `SpentElsewhere` names the first
  input another transaction spent. A leg that accepted a transaction, or
  that answers nothing, cannot be taken at its word, so a sender's sweep
  and a payee's payment both ask.
- **`purse`** owns the two payment actions the embedded wallet does not
  implement, for a priced question a host answers with 402 (BRC-105). On
  the client leg `CreateAction` pays exactly one P2PKH output of at most
  `MaxPay` from the pool, unbroadcast, as Atomic BEEF, which is what the
  SDK's AuthFetch asks a wallet for; `Settle` keeps the payment the host
  accepted and `Refund` returns every coin when none was. On the payee leg
  `InternalizeAction` (or its halves `Check`, `Broadcast`, `Await`, `Take`)
  takes a BRC-29 payment to this identity: each output must pay the key
  the identity derives for the remittance and the sender, and the
  transaction must verify against the headers, before it is broadcast and
  pooled with its derivation. A payment the network will never mine is a
  `RefusedError`. `External` is the client leg over any BRC-100 wallet,
  held to the same rules: the wallet is asked for the payment unsigned,
  signs it unsent (`noSend`), and on settle sends the accepted one
  (`sendWith`) and aborts the rest; a send that fails keeps the payment
  for a retry. It bounds what the wallet spends (only P2PKH change beside
  the payment, a fee of at most `MaxFee`), and `Record` and `Abort` recover
  a payment a crash left unsent. `Wallet` is what an application holds to
  use either.
- **`walletfund`** owns coin moving between an application's pool and a
  BRC-100 wallet: `Pay` has the wallet pay a script of the application's
  (`createAction`) and `Import` reads that payment for the pool once it
  has mined, waiting for it, and reading it by txid when the wallet paid
  from change of its own not yet mined; `Remit` hands the wallet a BRC-29
  payment to its identity key (`internalizeAction`). A payment made but not
  pooled is a `PendingError` naming its txid, also when wallet-toolbox's
  review error (`WERR_REVIEW_ACTIONS`) names the payment it made; a payment imported before and spent
  since is refused (`bwallet.ErrSpent`) when the chain view can say so.
- **`walletsheet`** owns a sheet of stamps that a BRC-100 wallet pays for. A
  `Maker` serves one compartment: `Fund` makes its first coin, `Hold` has the
  wallet sign a sheet from the compartment's coins (`Pick` chooses them) and
  keep it unsent, and `Send` and `Abort` finish it. Each of those goes to the
  application's `Journal` before it is acted on. A transaction on named coins
  is read before their signatures are made, one on coins the wallet chose
  before it is sent, and one the wallet added a coin or an output to is
  aborted. `Maker.Fees` has to be at the wallet's own rate. `Unsent`,
  `Unfinished` and `CoinsHeld` find from the wallet's own lists what a lost
  journal knew. `BackScript` and `Take` bring reclaimed stamps back to the
  compartment. `Trees` binds a Maker to `producer.Trees`: its `Fund` records
  a tree before it is sent, goes on with one it has paid for before it pays
  for another, and never builds on a sheet the wallet holds unsent; `Settle`
  finishes a record on the next start, or says that the tree never mines.
- **`heldpay`** owns a BRC-105 client's side of a payment the server holds
  for confirmation: `Tap`, a transport that keeps the payment sent and sees
  a hold (202 `ERR_PAYMENT_HELD`, or the older 402 without BRC-105
  headers), and `Mined`, which waits for the payment to mine before the
  same payment is sent again, paying nothing more.
- **`payee`** owns the payee's side of those payments, over the purse: the
  payee key (`HomeKey`, the home's root key in `identity.json`, and
  `KeyLine`, `CreateKeyFile` for the host's environment), the ledger a host
  appends each accepted payment to (`Payment`, versioned `LedgerV1` and
  `LedgerV2`, read by `ReadLedger` and written byte for byte as a host
  writes it by `Payment.Line`), the host's own rule over it (`Claims`: a
  txid once, a coin once, else 409), and `Settler`, which settles every
  payment the payee's record (`Record`, whose JSON is `Book`) holds neither
  as settled nor as refused. It checks each through the purse, broadcasts
  them all before it waits for any, at most `InFlight` at once, records
  each outcome as it comes, and counts the run in a `Report`. Whether a
  payment's coin was spent elsewhere is the purse's answer, from the leg's
  refusal and the node's view of the inputs (`chainview`): `payee` decides
  nothing about the chain itself. `BookFile` keeps a `Book` in a file of its
  own, for a home whose state has no place to embed one.
- **`payeecmd`** owns the payee verbs as a user meets them, the same in every
  application: `payee key -out FILE` and `payee settle <ledger>...
  [-in-flight N]`, their help, their refusals and their output. An
  application gives a `Command` its name, the directory of the payee's
  identity file, its streams, the errors that carry its exit codes and
  `Open`, which opens its home for settle (the purse, the record, the pool).
  It binds the flags to the application's own flag set through `FlagSet`,
  so the library parses no command line itself.
- **`acceptance`** owns how much evidence a payment needs before the
  receiver acts on it. `Policy.Decide` is the value discriminator: a
  payment at or below the threshold is `Fast`, one above it is `Hold`, and
  the threshold is static satoshis or US cents through a `PriceSource`, zero
  (everything held) when the price is unknown or stale. `Exposure` bounds
  what the fast path has taken and not seen mined, per payer and in total,
  within a window, and holds a flagged payer. `Verifier.Accept` checks a
  payment (well formed, final, pays each `Output`, no more out than in, SPV
  of its ancestry to mined proofs against the receiver's headers),
  broadcasts it on the receiver's own leg, and for a fast decision asks the
  broadcasters' status and the node's spend view, through an optional
  watch window. `Verifier.Confirm` waits for a held payment's proof and
  checks it against the headers; `Monitor` watches fast payments until
  they mine, and reports and flags one that is lost. The zero `Policy`
  holds every payment.

### Reader

- **`headers`** owns the chain tracker, the root of trust for every proof a
  reader checks. A 404 from the header service is "not held yet", and any
  other failure is an error, never a false answer, so an outage is not read
  as a forged proof. A source that serves header fields (WhatsOnChain,
  chaintracks, block-headers-service, arcade's header server) has each
  header's proof of work checked against the network's floor, and
  `HeaderAt` hands an application with no node a block's checked hash and
  time by height.
- **`hostset`** owns which address answers for an overlay host: DNS or a
  static list as the source, a first, random or all policy, and an optional
  quorum of distinct hosts whose bodies the caller compares.
- **`lookup`** owns the BRC-24 output-list client over `hostset`. It does
  not use go-sdk's resolver, which runs discovery against public trackers
  when unconfigured.
- **`module`** owns the contract an overlay module satisfies in Go: topic
  managers, lookup services, the payloads a host hands them, the host they
  are built against and the restore seam, in go-sdk's types. It imports no
  engine; an engine's host adapts these shapes to its own calls. Go only:
  `WithSubmission` and `Submission` (the submission's bytes, for a manager
  that decides on the wire form), `HydratedOutput`, and the optional
  `Replayer` a chain application's lookup service satisfies to repair its
  host's gaps by ordered replay (`ReplayRequest`, `ReplayObject`,
  `ReplayAnswer`, `Ask`).
  [overlay-engine](https://github.com/lightwebinc/overlay-engine) is the Go
  host that mounts modules written to it. A host that mounts a module is fed by the
  [overlay bridge](https://github.com/lightwebinc/overlay-bridge), which
  submits each delivered object to the host's submit route per topic; the
  module sees only this contract.
- **`replay`** owns the walk behind a `module.Replayer`: it asks a peer's
  lookup service, with the application's own questions, for what this host
  lacks, and answers the objects to submit in chain order, each token in the
  BEEF of the token and its parent (`chaintoken.TokenBEEF`) with minimal
  paths, its parent first, bounded per call and resumable by a cursor.
- **`denylist`** owns the one deny file a host's operator keeps: its
  grammar (`site`, `host`, `owner`, `key`, `root`, `sha256`, `origin`,
  `domain`, and `h`, the hash of any other entry), what makes a line a
  problem, and the reload that never fails open. A web node, a zone
  renderer and a storage provider each open it with the kinds they act on.
- **`bstoreclient`** owns the few S3 requests an application makes of a
  [bstore](https://github.com/lightwebinc/bstore) gateway for objects it
  keeps there (`PutObject`, `GetObject`, `HeadObject`, path-style), each
  signed with AWS Signature Version 4 over the standard library alone, so
  an application links no S3 SDK and nothing of bstore (which imports this
  module). Every read is bounded by the caller; the secret key is never
  printed.
- **`engineask`** owns an application's ask that the overlay engine on its
  own host carry its topics
  ([overlay-engine](https://github.com/lightwebinc/overlay-engine)'s
  `POST /admin/topics`, which answers loopback callers only). An `Asker`
  holds one ask (an id, a lifetime and the list items it appends to the
  engine's settings), sends it at once and again at half the lifetime, and
  does not withdraw it when it stops, so a restart never makes the delivery
  edge withdraw and grant the topics again. A `Refused` answer (400, 403,
  404, 405, 413) is asked again only at the refresh interval; any other
  failure is tried again sooner. Go only.
- **`resolve`** owns BRC-169 handle resolution and BRC-180 overlay discovery
  under a strict client policy: HTTPS only, system roots only, no proxy,
  redirects only within the origin, bounded bodies. It does not go looking
  for a service the domain's manifest does not declare.
  `CheckHandleCertificate` verifies the BRC-52 handle certificate a
  resolution answer carries (BRC-169 section 4.1: signature, certifier,
  handle and domain, subject, and the revocation outpoint against spend
  sources the caller gives), through go-sdk's certificate signature check.
- **`knownkeys`** owns the grammar and store of a pin file: pin, rotate,
  retire, forget. A malformed line is an error, never a skipped pin, and a
  file other users can write is refused.
- **`keyref`** owns the reading of a reference a person typed: a key,
  a name or an alias. `Resolver` answers the key in the order that asks
  the least: a key and an alias for a key ask nobody, a pinned name is
  answered from the pin file, and only then is the name's domain asked. It
  holds a domain to a pin when asked to check, and checks no certificate:
  that is `resolve`'s, with the caller's revocation source.
- **`verify`** owns the refusal vocabulary (`Code`), the SPV verdict on one
  transaction (`Check`) and the carrier check every reader runs
  (`VerifyCarrier`). It refuses a nil chain tracker rather than let the SDK
  dial a public service in its place. `Check` is the overlay plane's SPV,
  with no finality rule, since a carrier is not final by design: every
  proof it reaches is verified against the tracker, and then go-sdk's
  `spv.VerifyScripts` checks the unmined transactions' scripts, amounts and
  shape. A payment, which must be mineable, is checked with go-sdk's
  `spv.Verify` by the packages that take one.
- **`guard`** owns the checks on bytes someone else supplied before the SDK
  allocates for them or trusts them: a structural walk of a BRC-74 BUMP, a
  BEEF and a raw transaction, each bounding every declared count and length
  by the bytes present, and the one canonical encoding of a compressed
  public key.

- **`termsroute`** is a host's terms route in Go, the twin of the TypeScript
  package's host entry point (`ts/src/host`): `Front` (BRC-104 server side
  over go-sdk's `auth.Peer`, BRC-105 priced questions, the terms document and
  price list), its hardening (`HandshakeBudget` checked before any signature
  work, a `KeyedBudget` of signed responses per session, `SeenRequests`
  replay refusal, bounded `Sessions` as the Peer's session manager), the
  payee `Ledger` as a host writes and reads it (the `payee` package's lines
  byte for byte, with the host's decision in either layout), and payment
  acceptance (`Gate` over `acceptance`, with `ParseAcceptConfig` reading the
  same `<APP>_` variables the TypeScript host reads, WhatsOnChain as the
  node view for a host with no node). The application's service is an
  `Answerer` (`Restored`, `Classify`, `Answer`); `Classify` and `Answer`
  see the asker's identity through `Caller` when the request was
  authenticated, so a service can refuse a question to an asker before any
  price is quoted. Status codes, bodies and metric names are the
  TypeScript route's, so a client sees one route whichever language the
  host is written in.

### Terminal

- **`termsafe`** owns what reaches a terminal from text someone else wrote:
  `Sanitize` passes printable text and newlines, drops every control
  character, every escape sequence but a color one the reader asked for,
  and the zero-width and bidirectional characters that disguise one string
  as another, and bounds the result at 200 lines of 512 columns.
  `Validate` and `ValidateBounded` are the publishing side of the same
  rules. It is the one package about terminals, and it still reads no
  environment itself: `UTF8Locale` takes the application's lookup.
- **`sanitize`** owns the character rules a renderer of any kind applies
  before it shows text someone else wrote, so that a terminal and a web
  page show the same characters: `Filter` maps a tab to a space and the
  line and paragraph separators to LF; removes controls but LF, escape
  sequences, the bidirectional controls, the zero-width and invisible
  characters, the supplementary variation selectors and tag characters
  outside a listed emoji tag sequence; keeps U+FE0E and U+FE0F only in a
  listed emoji variation sequence; and keeps U+200D only between two
  Extended_Pictographic characters. The property table it reads is
  generated from Unicode 15.1's emoji data and embedded, and the TypeScript
  twin reads the same bytes; neither uses its runtime's Unicode tables.
  `termsafe` is unchanged: a terminal renderer runs `Filter` and then
  `termsafe`, which also bounds the value and drops what it does not
  print.

### Tests

- **`goldentest`** holds the helpers the packages' tests share: the fixed
  test key (32 bytes of 0x42, never for real use), hex and transaction
  parsing that fail the test, and a chain tracker that knows only the roots a
  test hands it. No binary should import it.
- **`testchain`** holds a local stand-in chain for tests and local trials:
  it mines what it is sent, each transaction in a block of its own, and
  serves a node's JSON-RPC and asset API, an ARC-compatible broadcaster, a
  fabric ingress and a header source, and is itself a chain tracker. It
  refuses what a node refuses in the ways that matter to a test: a missing
  or spent input, immature coinbase, a script that fails, a non-final
  transaction. A test sets `Hold`, `Refuse` and `Busy` to stage what a
  network does. There is no proof of work and no real block; nothing that
  moves value should import it.

`TestHelpersStayInTests` fails on a production import of either anywhere in
the module.

## Parse and guard before trusting

Every byte string that arrives from another party is hostile until checked,
and the rule for length-prefixed data is that a declared length is a claim,
checked against the bytes actually present before it sizes any memory. A
count a few bytes can declare can ask for an allocation that ends the
process with an out-of-memory no `recover` sees, so checking after the
allocation is too late.

Where the library applies it:

| Input | Guard | Where |
|---|---|---|
| A BRC-74 BUMP from a service | `guard.ParseBUMP` walks it allocating nothing, refuses any level count the remaining bytes cannot encode and any trailing byte, then parses under a `recover` | `nodeapi.ProofFor`, `nodeapi.Asset.MerkleProof` |
| A BEEF from an overlay host, or kept by the application | `guard.ParseBEEF` walks V1, V2 (with its txid-only entries) and Atomic BEEF allocating nothing, bounds the BUMP count and each BUMP, the transaction count, every input, output and script length by the bytes remaining, refuses trailing bytes, a BEEF of no transactions and a transaction of no inputs, applies the caller's total-size bound, then parses under a `recover`. go-sdk bounds its own counts too from v1.5.2, but the protection does not rest on the pin | `verify.VerifyCarrier`, `funding.Rebuild` |
| A raw transaction from a node, a wallet or the application's state | `guard.ParseTransaction`, the same walk for one transaction | `funding.Rebuild`, `producer.Payer.Parent` |
| A node's transaction answer, raw or Extended Format (BRC-30) | `guard.RawTransaction` walks either form the same way, the Extended Format's previous outputs included, and returns the raw form, dropping those outputs | `nodeapi.Asset.TxRaw` |
| A public key from the wire | `guard.ParsePubKey` takes 33 bytes, prefix 0x02 or 0x03, x below the field prime and on the curve, and nothing else. go-sdk before v1.7.7 took a compressed key whose x is at or above the prime and wrote it back unreduced, a second encoding of one point; the guard is in front of every key whatever the SDK does | `carrier.Validate`, `bwallet.Counterparty`, `knownkeys`, and every PushDrop lock through `pushdrop.CheckCanonical` |
| A PushDrop lock | `pushdrop.CheckCanonical`: the lock is exactly the script the template writes for its key and fields; go-sdk's decoder reads wider pushes, trailing opcodes and other key encodings as the same fields | `pushdrop.DecodeTagged`, `carrier.Decode`, `carrier.DecodeFunding` |
| A CBOR record | the decoder checks every declared length against the bytes present before allocating, and bounds nesting at `MaxDepth` | `cbor.DecodeValue` |
| An application record | `record.Decode` checks the record's own bound before the decoder runs, then the entry count against `MaxKeys`; `Fields.Array` and `Fields.List32` check a list's length before the caller allocates for its elements | `record` |
| A BEEF a host is asked to admit | `chaintoken.ReadWire` applies the caller's bound and `guard.CheckBEEF` before it reads anything, so every count it then follows fits the bytes present; the TypeScript `readWire` runs the same walk (`checkBEEF`) before the SDK's readers | `chaintoken`, `wire.ts` |
| A locking script | `pushdrop.FirstPush` and `pushdrop.Fields` hold every declared push length to the bytes present and return slices of the script, allocating nothing for the data | `pushdrop`, `chaintoken.ReadOutput` |
| A payment handed to a wallet | `guard.ParseBEEF` under `guard.DefaultBound` before anything is derived or broadcast | `purse.Check` |
| A host's payment ledger | a line is read to `MaxLine` (16 MiB); a version 1 line's coins are read through `guard.ParseBEEF` under `guard.DefaultBound` | `payee.ReadLedger`, `payee.Payment.Spends` |
| A record's store references | `MaxRefs` (64 stores), `MaxRefMembers` (8 members per entry), `MaxRefName` (64 bytes), `MaxMembers` (1024 per manifest) bound the work one record can ask of a reader | `store` |
| An HTTP response | every body is read to a bound before it is parsed, and most clients refuse one over the bound rather than parse a truncated answer | `headers`, `nodeapi`, `hostset`, `resolve`, `publish`, `wirewallet` |

Beyond the bytes, every walk of `guard` holds what it admits to
`guard.DefaultLimits` (100,000 transactions and 100,000 BUMPs a BEEF,
100,000 inputs and 100,000 outputs a transaction, a script of 16 MiB, a
BUMP of 8 MiB), which bound the work a well-formed object can ask of its
reader after the parse. One more limit is the caller's to set:
`Limits.Ancestry` bounds a transaction's ancestry counted by paths, the
work of a walk that visits a transaction once for every path leading to
it. go-sdk walked that way before v1.7.3, when n transactions that each
spend two outputs of the one before cost 2^n steps; at this module's pin
it visits each transaction once, so `DefaultLimits` sets none. Inside a
transaction a count written wider than its value needs is refused, as a
node refuses it, so a transaction has one id.
`CheckBEEFWithin`, `ParseBEEFWithin`, `ParseTransactionWithin` and
`ParseBUMPWithin` take a caller's `Limits` instead. Fuzz targets cover each walk (`FuzzCheckBEEF`,
`FuzzCheckBEEFWithin`, `FuzzParseTransaction`, `FuzzParseBUMP`,
`FuzzRawTransaction`), and `TestNoUnguardedParse` fails when a package
outside `guard` calls one of go-sdk's readers of transactions, BEEF or
BUMPs, except at the three calls it lists with their reasons and in the test
helpers `testchain` and `goldentest`.

After parsing, a reader checks what an answer is before believing what it
says. `VerifyCarrier` checks the commitment against the one asked for before
anything the carrier says about itself, applies the caller's expectations
before any header lookup, and only then proves the funding parent. A proof
from a node must name the transaction it was requested for, because a valid
proof of some other transaction verifies perfectly and proves nothing.

## Applications supply their own constants

Nothing in the library chooses a derivation, a tag, a record magic, a topic,
a basket, an RPC id or a pin-file header. Every one arrives as a parameter:

- `pushdrop.Derivation` and `carrier.Params` carry the derivation protocol,
  key id and funding tag.
- `bwallet.Profile` carries the fund-key derivation, the basket, the version
  string and the legacy coin-file name, and has no default.
- `nodeapi.RPC.ID` is required, and `knownkeys.Save` requires the header.

A default would quietly re-key an application that forgot to pass its own,
or put one application's name on another's requests. Because these values
are hashed into keys or written on chain, they are frozen once an
application first uses them; [configuration.md](configuration.md) lists
which. The values applications have chosen are recorded in
[registry.md](registry.md), so that no two collide. One package is the exception, by design: `boxrec` is bbox's contract, with
bbox's values in it, held here so that a second application speaks it with
the same code rather than a copy. The library's own tests
use a derivation and tag reserved for tests (`[1, "vector sample"]`, prefix
`vx`) that no application may use.

## Go and TypeScript twins

An overlay host that admits an application's outputs runs a topic manager
and a lookup service, in TypeScript or in Go (against `module`). The package
under `ts/`, `@lightwebinc/bcommon`, holds the parts of the Go library such a
module needs to read what a producer wrote:

| Go | TypeScript |
|---|---|
| `cbor.Encode`, `cbor.DecodeValue` | `encode`, `decodeValue` |
| `store.EncodeRefs`, `store.DecodeRefs`, the `MaxRef*` bounds | `encodeRefs`, `decodeRefs`, the same bounds |
| `pushdrop.Derivation.ExpectedLockingKey` | `readerLockingKey` |
| `pushdrop.Tagged.VerifySignature` | `verifyFieldSignature` |
| `carrier.DecodeFunding` | `decodeFunding` |
| `carrier.Decode` with `Carrier.Validate`, `carrier.Commitment`, `carrier.LockTime` | `decodeCarrier` (and its steps `inspectScript`, `payloadRefusal`, `mineableRefusal`, `unlockingRefusal`, `lockRefusal`, `signatureRefusal`), `commitment`, `LockTime` |
| `carrier.CheckUnlocking`, `carrier.SigHashType` | `unlockingRefusal`, `SigHashType` |
| `guard.ParsePubKey`, `guard.ParsePubKeyHex` | `strictPublicKey`, `strictPublicKeyHex` (and `readerLockingKey` applies it to the identity) |
| `pushdrop.CheckCanonical` | `decodeStrictPushDrop` (and `decodeFunding` and `inspectScript` apply it) |
| `pushdrop.FirstPush`, `pushdrop.Fields`, `pushdrop.Script` | `firstPush`, `pushFields`, `pushDropScript` (and `minimalPushBytes`) |
| `record.Decode` and its steps, the `Fields` readers, `record.CheckExtra`, `record.Encode`, `record.Claims`, `record.MaxKeys` | `recordReader` (`decode`, `decodeMap`, `split`, `checkMagic`, the readers, `checkExtra`, `encode`), `claimsRecord`, `MaxKeys` |
| `guard.CheckBEEF` | `checkBEEF` |
| `chaintoken.ReadWire`, `Wire.Token`, `Wire.Carrier`, `Wire.Alone`, `MinimalPath`, `MergedPath`, `TokenBEEF`, `Stored`, `Mined` | `readWire`, `tokenShape`, `carrierShape`, `aloneShape`, `minimalPath`, `mergedPath`, `tokenBEEF`, `storedToken`, `mined` |
| `chaintoken.ReadOutput`, `Output.LockedTo`, `Output.Signed`, `Output.SignedBy`, `Spends`, `VerifyField`, `CheckDER` | `readTokenOutput`, `tokenLockedTo`, `tokenSigned`, `tokenSignedBy`, `tokenSpends`, `verifyField`, `strictSignature` |
| `sanitize.Filter`, `sanitize.UnicodeVersion` | `filterText` (a string) and `filterBytes` (UTF-8 bytes), `UnicodeVersion` |
| `commit.HashLeaf`, `NodeHash`, `RootOfBytes`, `RootOfLeafHashes`, `RootOfSubtrees`, `ProveBytes`, `ProveLeafHashes`, `ProveSubtrees`, `VerifyBytes`, `PathLen`, `VerifyAt`, `RootAt`, `Builder`, `SegmentRoot`, `SegmentWriter` | `hashLeaf`, `hashNode`, `rootOfBytes`, `rootOfLeafHashes`, `rootOfSubtrees`, `proveBytes`, `proveLeafHashes`, `proveSubtrees`, `verifyBytes`, `pathLength`, `verifyAt`, `rootAt`, `RootBuilder`, `segmentRoot`, `SegmentWriter` |
| `acceptance.DefaultPolicy`, `Policy.Threshold`, `Policy.Decide`, `Exposure`, the fast path's reading of an `ArcadeStatus` | `defaultAcceptancePolicy`, `paymentThreshold`, `decidePayment`, `PaymentExposure`, `arcadeVerdict` |
| `carrier.FundingLock`, `carrier.Mint`, `carrier.SweepAt` without a fee input, `mint.Fees.For`, `pushdrop.Derivation.Lock` and `Unlocker` | `fundingLock`, `mintCarrier`, `sweep`, `feeFor`, `lockFields` and `unlocker` (the writer, `writer.ts`) |
| `nodeapi.WoC.Spender`, `Proof`, `TxRaw` | `WocHttp.spender`, `proof`, `raw` (main entry; also re-exported by the host entry) |
| `chirp.EncodeRoot`, `EncodeBranch`, `DecodeRoot`, `DecodeBranch`, `Kind`, `BuildTree`, `Build`, `Verify`, `Identifier`, `ParseIdentifier`, `URL`, `ParseURL`, `ValidMediaType`, `Reason` | `encodeRoot`, `encodeBranch`, `decodeRoot`, `decodeBranch`, `nodeKind`, `buildChirpTree`, `buildChirp`, `verifyClosure` (async over the fetch), `chirpIdentifier`, `parseChirpIdentifier`, `chirpURL`, `parseChirpURL`, `validMediaType`, `ChirpError.code` |
| `module.TopicManager`, `InputIdentifier`, `LookupService`, `SpendListener`, `RetentionListener`, `Restorer`, `OutputAdmittedByTopic`, `OutputSpent`, `Output`, `Host`, `Metrics`, `RestoreStorage`, `Module`, `Factory` | `TopicManager`, `LookupService`, `OutputAdmittedByTopic`, `OutputSpent`, `Output`, `ModuleHost`, `RestoreStorage`, `Module` and the module's default export (`engine-types.ts`); the member table is in the Go package's documentation, and its test holds the two to each other |

The TypeScript `decodeCarrier` applies the same checks in the same order as
the Go `Validate`, and reports a refusal as one of a small fixed set of
strings, because a topic manager counts it as a metric label.

Both refuse a carrier whose input is not spent by exactly one canonical
signature push: one input, and an unlocking script that is exactly one
minimally encoded push of a strict DER signature (BIP 66) with R in
[1, n-1] and S in [1, n/2], then the sighash byte SIGHASH_ALL|FORKID (0x41).
The script interpreter accepts looser forms, a high S, a wider push, an
extra push or a no-op, and each is a different txid spending the same
funding output with the same record, so without the check anyone who saw a
carrier could present a spend of its funding output under another txid, and
a host would read the record as retracted. In Go the refusal is `carrier.ErrUnlocking`, reported
by `verify.VerifyCarrier` as `REFUSED-UNLOCKING`; in TypeScript it is
`non-canonical-unlocking`, which `decodeCarrier` returns after the finality
check and before the lock. A host that must decide on a transaction before
it knows which output is the record calls `unlockingRefusal` on its own.

The package also carries the overlay engine's module interfaces (`TopicManager`,
`LookupService`, `Module` and the rest) and, under the separate
`@lightwebinc/bcommon/testing` entry point, Node test helpers that drive a
lookup service in the engine's own order.

The Go record reader returns sentinel errors, which an application counts
by `record.Reason`. The TypeScript `recordReader` takes the error to throw
instead, a function from a label and a detail to the application's own
refusal, so that a record refusal is one of the application's refusals and
not a second kind its callers must tell apart. The steps, their order and
their labels are the same.

A topic manager that admits a mined token must read the BEEF it was
submitted in, as declared, because what the BEEF holds is part of the rule.
`readWire` does that, after the same structural walk the Go guard makes
(`checkBEEF`): every count and length the bytes declare is held to the
bytes present before the SDK's readers follow it, and every count and
length inside a transaction to its shortest form. The SDK's own readers
refuse some paths the Go reader reads and a shape then refuses, a path
listing one offset twice for one; either way the BEEF is refused as a BEEF,
and the vectors hold both languages to the same verdict on every case.

The renderer filter is the one twin a host does not need: a web renderer
runs it in the browser, over the same table, held to the same corpus
(`sanitize-v1.json`) byte for byte. Invalid UTF-8 becomes U+FFFD as the
WHATWG decoder (TextDecoder) replaces it, which the Go side does too, so a
value read from bytes filters the same in both.

A host or a provider that checks a stored object needs the byte-leaf roots
and the CHIRP codec, so both have twins, held to the same vectors
(`bytetree-v1.json`, `chirp-v1.json`) and the same refusal codes in the same
order. The streaming `chirp.Chunker` has none: a publisher builds closures,
a host checks them. Nor do `ParallelChunker`, `BuildParallel`,
`Incremental` and `commit.SegmentRoots`: they are speed, not rules, and a
host module checks a closure with `verifyClosure`, whose answer they do
not change.

A web page that writes through the user's wallet needs the carrier
builders, so they have twins too (the writer): the funding lock, the
carrier and the self-paying sweep, every key operation through a BRC-100
wallet's `getPublicKey` and `createSignature` as the Go builders call
`wallet.Interface`, held to `transactions-v1.json` byte for byte. The tree
itself is minted by the wallet's `createAction`, which pays, so `mint`, the
fee-input sweep and the producer's pool, payer, proofs and recovery stay Go
only.

The builders `mint` and the fee-input `carrier.Sweep`, the 32-byte-leaf
RFC 6962 functions, the network clients, `verify`, `keyed`, `purse`, `payee`,
`acceptance`'s `Verifier` and `Monitor`,
`chainview` and `testchain` have no TypeScript twin: a topic manager reads
outputs, it does not build them, pay for them, or hold a key. A host's
ledger is written by the host itself, and `payee` reads and writes the same
bytes.

A host that answers a priced question takes the payment in TypeScript, so
it needs the value discriminator there too: the twin is the decision alone
(the threshold, the price's fail-safe, the per-payer and total exposure,
and how a broadcaster's status reads), with the same reason labels. The
evidence (the host's own broadcast, the status read, the node's spend
view) is gathered by the host with its own clients.

The runtime entry point imports nothing but its peer `@bsv/sdk`, pinned
exactly at 4.1.2, and nothing from `node:`, so a browser can load it too.

## One set of vectors for both

Both halves are tested against the same files in `testdata/vectors`, which
a separate generator writes with code that shares nothing with the library
(an independent CBOR encoder, its own RFC 6962 implementation, go-sdk's
primitives called directly). The Go tests rebuild each vector byte for byte;
the TypeScript tests read the same files, never a copy, and decode and
verify what the Go side built. A change that moves a vector is a change in
bytes applications may already have committed to the chain. See
[vectors.md](vectors.md) for the families and what each side checks, and
[versioning.md](versioning.md) for why one tag versions both languages.

## Imports

Every package, in production code and in tests, imports only the standard
library, go-sdk and other packages of this module. `TestBoundary` and
`TestBoundaryFiles` enforce it, and `make deps-check` holds `go.mod` to one
direct requirement at the pinned version. See
[dependencies.md](dependencies.md).

No package takes on what belongs to the application's command: flags,
logging, the environment, the user's configuration directories, the
standard streams, other processes or the process's exit.
`TestNoProcessConcerns` reads every library file for them, and
`TestTermsafeImportsOnlyTheStandardLibrary` keeps the terminal filter free
of go-sdk. `TestLayers` holds the packages of shared application code to
their place in the graph, and `TestHelpersStayInTests` keeps the test
helpers out of every production import.
