# bcommon

[![CI](https://github.com/lightwebinc/bcommon/actions/workflows/ci.yml/badge.svg)](https://github.com/lightwebinc/bcommon/actions/workflows/ci.yml)
[![CodeQL](https://github.com/lightwebinc/bcommon/actions/workflows/codeql.yml/badge.svg)](https://github.com/lightwebinc/bcommon/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/lightwebinc/bcommon)](https://github.com/lightwebinc/bcommon/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/lightwebinc/bcommon.svg)](https://pkg.go.dev/github.com/lightwebinc/bcommon)
[![Go version](https://img.shields.io/github/go-mod/go-version/lightwebinc/bcommon)](go.mod)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

> [!WARNING]
> **Experimental software.** bcommon is part of [bstack](https://github.com/lightwebinc/bstack),
> the applications and patterns built on [BSV Layered Multicast](https://github.com/lightwebinc/bsv-multicast).
> It is published to be built on and improved. Interfaces, formats and behavior may change
> rapidly between releases; pin an exact version.

bcommon is a Go library of building blocks for BSV overlay applications that
publish and verify committed records: the codec a record is written in, the
roots and store references it commits to, the derivation and PushDrop outputs
that lock it, the carrier and mined transactions that put it on chain, the
BEEF a host admits them in, the clients a producer and a reader talk to, and
the SPV check a reader runs. An
application supplies its own schema, derivation, tags and wallet profile as
parameters; nothing here names one.

![An application supplies its own parameters, and bcommon gives it the building blocks a producer publishes a committed record with and a reader checks it with](docs/figures/building-blocks.svg)

One tag versions both the Go module and the TypeScript package; what a v0
minor or patch may change is in [docs/versioning.md](docs/versioning.md).

## Packages

| Package | What it provides |
|---|---|
| `cbor` | Deterministic CBOR, an RFC 8949 subset; the decoder refuses anything non-canonical |
| `record` | The bounded, ordered reading of an application record: a canonical CBOR map with integer keys, a magic and preserved unknown keys, refused for the first rule it breaks |
| `commit` | RFC 6962 Merkle roots, inclusion paths and their verification, over 32-byte commitments or leaves of any length: a streaming root, the root of content cut into fixed segments, per-block subtree roots, and the compact path whose sides follow from the index and the leaf count |
| `chirp` | CHIRP (BRC-167) version 1 and its profile 1: root and branch node codecs, the canonical construction from content (in memory or streamed), closure verification object by object, and the UHRP object identifier and CHIRP URL of a hash |
| `store` | Store reference entries, manifests, and the rule that computes a store's root from its entry and its members' commitments |
| `pushdrop` | BRC-42/43 derivation under counterparty Anyone, tagged PushDrop locks, unlockers and decoding, and a lock read leniently and rebuilt canonically from raw script bytes |
| `carrier` | An unmineable carrier transaction that commits a payload, and the funding lock, decode and sweep it spends from |
| `chaintoken` | The BEEF a host admits a mined chain token, an unmined carrier and a mined sweep in, read exactly as declared on the wire and held to exactly what the object needs, and a token output held to its key |
| `keyed` | The content key of BRC-369 keyed content, its symmetric key and commitment, the check on an unwrapped key, BRC-2's symmetric form, one BRC-369 segment, and a content key's wrap under a group epoch with the application's domain string |
| `groupseal` | The envelope that seals a key to a borg group's receiving key: ECIES over secp256k1 with the ephemeral key's x carried, bound to the hall, organization, group and epoch; a 32-byte key seals to 80 bytes, the size of a wrap to a person. Version 1 is frozen (first published by beefcat v0.8.0): a change is a new version |
| `mint` | Builders for a state transition, a funding tree of at most 1023 funding outputs, a payment and a spend of outputs the caller holds, with a fee loop that signs to measure the size and rebuilds at an exact integer rate (satoshis per bytes, as miners publish it) until the fee covers it |
| `feepolicy` | Where the fee rate comes from: a static policy, or a broadcaster's published `/v1/policy`, cached and held to minimum and maximum rates |
| `funding` | Funding-tree state kept between runs, and the BEEF kept for transactions spent before they mine |
| `guard` | A structural walk of a BRC-74 BUMP, a BEEF or a raw transaction before the SDK allocates for it, and a public key taken only in its canonical encoding |
| `nodeapi` | The chain views an application reads (transactions, proofs, spends, known) as narrow interfaces, over a Teranode JSON-RPC and asset API client or WhatsOnChain, picked per method from a specification, with every proof checked against the caller's headers |
| `bwallet` | An embedded BRC-100 wallet backend and coin pool, a Signer, BRC-29 derivations, and the import of a funding payment from the user's wallet BEEF or by txid, keyed by an application profile |
| `wirewallet` | A BRC-100 wallet over the wallet wire, loopback only, and a handler that serves one; past loopback, a client for a wallet's gate (`auth+https`): TLS 1.3 on a pinned P-384 key with BRC-103 mutual authentication inside |
| `walletgate` | The wallet gate's decision on each call: permissions named from the call's BRC-43 terms, decided by a `Decider` (borg's enforce, or a policy file), per-caller limits on spend (fee included), calls and size, and a hash-chained receipt log written before the wallet is asked |
| `jsonwallet` | A BRC-100 wallet over the JSON form of its HTTP interface, as a desktop wallet application serves it, loopback only; and `Open`, which takes any kind of wallet (JSON, the wire, a gate) from one URL setting |
| `contextkey` | A key for one context (a zone, a site, a membership) from any BRC-100 wallet by one HMAC, so that a principal's units cannot be tied to each other or to its identity key; the protocol and label grammar are in [docs/context-keys.md](docs/context-keys.md) |
| `interestsig` | BRC-77 signatures to anyone over topic interest datagrams (BRC-223 wire version 1): the announcer's signer, the hop's check with public keys alone, and the key lists a hop accepts |
| `publish` | The settlement leg (EF to an ingress, hex to a node RPC, arcade by default, ARC) and the BEEF object leg to an overlay host, which never share a socket, plus a transition journal |
| `producer` | A producer's orchestration: fee inputs and change from a coin pool, settlement, the funding-tree lifecycle, the one kept copy of each unproven transaction, and proof collection that republishes what has mined |
| `chainview` | Whether a transaction can still mine: a settlement leg's error read as a definitive refusal or as transient, and the input another transaction spent |
| `race` | A paid race, written once: a bounty in one output, hosts ranked by first sight, the first K that pass paid by rank to keys BRC-29 derives. The decision (`Rank`, `Settle`, `Payouts`), the payee's checks of a spend of the bounty (`Bounty.At`, `Bounty.Find`), and the payer's settlement and reclaim transactions. No state, no wire form, no proof check: those stay each application's |
| `purse` | The client and payee legs of a BRC-105 payment for a priced question, over the embedded wallet or any BRC-100 wallet (`External`): pay one output on a 402, and take a BRC-29 payment into the pool |
| `bca` | Certified addresses: an IPv6 address only one key can claim, its interface identifier a hash over the key's registration mined in a block (RFC 3972's layout, the work of the mining block in place of its hash puzzle). The registration profile, the certificate's one encoding, `Verify` against the checker's own header source, the modifier tree, and the network prefix derived from a topic |
| `headerwork` | A block header's proof of work, read and made (leading zero bits, a compact target, a search of nonce and timestamp for a target, the same result for any worker count), and a store of the roots and headers a program is handed in a file, as a chain tracker |
| `sigbackend` | The secp256k1 ECDSA backend go-sdk signs and verifies with, process-wide: go-sdk's own, the BSV node's native library (build tag `bdk`, cgo), or a verifier an application registers |
| `walletfund` | Coin between an application's pool and a BRC-100 wallet: the wallet pays the pool (`createAction`), and the pool pays the wallet back (BRC-29 by `internalizeAction`) |
| `walletsheet` | Sheets of stamps a BRC-100 wallet pays for, one compartment at a time: held back, journaled, then sent, from a named coin the wallet may not add to |
| `payee` | The payee's side of those payments: the payee key, a host's versioned ledger of accepted payments read and written byte for byte, the host's replay and conflict rule, and an idempotent settle run into the pool with its counts |
| `unicast` | Publishing without the plane: each object submitted to every host on its own, retried per host, counted against a quorum, an answer that admits nothing optionally confirmed by a lookup, per-host tallies, and a facade that fans out for code that publishes through one |
| `heldpay` | A BRC-105 client's side of a payment the server holds for confirmation: a transport tap that keeps the payment sent and sees a hold (202 `ERR_PAYMENT_HELD`, or the older 402 without BRC-105 headers), and a wait for the payment to mine before the same payment is sent again |
| `payeecmd` | The payee verbs of an application's command line, `payee key` and `payee settle`, with their flags, help and words, bound to the application's own flag set, streams, exit codes and home |
| `acceptance` | The value discriminator for an incoming payment: fast on SPV, the receiver's own broadcast and the network's verdict at or below a threshold, held for a proof above it, bounded per payer and in total, and a monitor that flags a payer whose fast payment is lost |
| `headers` | A chain tracker over WhatsOnChain, chaintracks, block-headers-service, arcade's header server or an [overlay-bridge](https://github.com/lightwebinc/overlay-bridge), checking proof of work; and the rule a module on an overlay host reads its header source by |
| `chaincfg` | What a program reads the chain through, built from its configuration: the chain view, the header source and the tip, the settlement leg and the miner fee policy, with the zero-infrastructure defaults; and the import of a payment from the user's wallet into the program's coin pool |
| `binding` | The one text form every service under a domain name is bound in (`_<label>.<name> TXT "v=<label><version> field=value ..."`) and the registry of its labels, which a zone's guard protects; [docs/bindings.md](docs/bindings.md) (Go only) |
| `denylist` | The deny file a host's operator keeps, read the same way by a web node, a zone renderer and a storage provider: one grammar, each reader acting on its own kinds, problems reported by line, and a reload that never fails open (Go only) |
| `engineask` | An application's ask that the overlay engine on its host ([overlay-engine](https://github.com/lightwebinc/overlay-engine)) carry its topics (`POST /admin/topics`, Go only): one ask kept alive at half its lifetime, a refusal (the engine does not allow a key, an item, the lifetime or one more ask) told from a failure that passes, and no withdrawal on stop, so a restart never makes the delivery edge withdraw and grant the topics again |
| `bstoreclient` | A client of a [bstore](https://github.com/lightwebinc/bstore) S3 gateway over the standard library alone (Go only): `Put`, a bounded `Get` and `Head` of an object, path-style, every request signed with AWS Signature Version 4; the secret key is never printed |
| `hostset` | Host sources and quorum fan-out across the addresses behind one overlay host |
| `lookup` | A BRC-24 lookup client for output-list answers |
| `module` | The engine-neutral contract an overlay module satisfies in Go, the twin of the TypeScript package's engine types: topic managers, lookup services and their payloads, the host a module is built against, and the restore seam, in go-sdk's types, with no engine imported; [overlay-engine](https://github.com/lightwebinc/overlay-engine) is the Go host that mounts modules written to it |
| `replay` | The walk behind a module's ordered replay (`module.Replayer`, Go only): a chain application's lookup service asks a peer, with its own questions, for what its host lacks, and answers the objects to submit in chain order, each token in the BEEF of the token and its parent with minimal paths, its parent first; bounded per call, resumable by a cursor |
| `termsroute` | A host's terms route in Go, the twin of `@lightwebinc/bcommon/host`: BRC-104 server side, BRC-105 priced questions, the terms document and price list, handshake and response budgets, replay refusal, bounded sessions, the payee ledger and payment acceptance (arcade, a node, or WhatsOnChain as the node view), with the TypeScript route's status codes, bodies and metric names |
| `authz` | The record of one authorization decision: a signed receipt naming the subject, the organization token it rested on and the grants and policy records it was decided against, under the library's own `[1, "authz decision"]` protocol; evidence, never authority |
| `resolve` | BRC-169 handle resolution and BRC-180 overlay discovery, under a strict HTTPS client policy, and the BRC-52 handle certificate checked against the domain's certifier key and a revocation source |
| `knownkeys` | The grammar and store of a pinned-key file: pin, rotate, retire, forget |
| `boxrec` | bbox's message contract, for any application that writes to a bbox office: the envelope and receipt records, the BRC-169 envelope sealed to a recipient (`SealEnvelope`), the plaintext and its payment member (`Payment.Object`), the office and box grammars (`NewOffice`), a host's admission rules and the lookup classes. It carries bbox's own registry values; bbox's `docs/spec.md` is the normative text and its generator owns the golden vectors |
| `principal` | A wallet's organization of one in borg: the root key and hall derived from the wallet, a device key, an organization found or minted in the background without making the application wait, and the local queue of units for the sealed index, committed on a 36-block grid; [docs/principal.md](docs/principal.md) |
| `keyref` | What a person typed where a key is wanted: a key, a name (`handle@domain`) or an alias from the person's own file, resolved at the client in the order that tells a domain the least |
| `postage` | The reference check for Internet Postage: a stamp proof (a carrier, its sheet and the sheet's own Merkle path) checked in one order, the application's profile apart from the door's policy (face value, made out to this door, one use here, age, confirmations, unspent), a sheet checked once and its carriers checked against it with no header lookup (`AddSheet`, `CheckOn`), who made a carrier whose sheet is not at hand (`CheckClaim`), the topic interest profile, and provable topics (`tm_pt_<sheet txid>_<n>`, `ProveTopic`: whose a topic is, from headers), and host stamps (`HostProfile`: an open stamp any hop checks), against `postage-v1.json`, `topic-v1.json` and `host-v1.json` (Go only) |
| `door` | A hop's side of topic interest postage (BRC-223 wire version 1): the sheets a sender hands over, the topic each stamp buys for one period, the hop's terms value, provable topics a sender proves it owns (`ObjectTopic`) and the policy that a bought topic be one (`OwnedTopic`, off by default), host evidence held per sender, topic and host (`Evidence`, `Hosts`), the reorg re-check (`Recheck`), a funded payment channel as a proof beside the stamp (proof kind 2, `Channels`, `AdmitChannel`: a hop's channel source vouches the channel is funded for the sender's key; a stale or unfunded answer refuses), and its answers to the interest receiver's authorizer (`Object`, `Admit`, `Terms`) in BRC-223's status values (Go only) |
| `hoststamp` | An application server's host stamps from its own funded home: a sheet of open stamps minted ahead of need, a carrier per wanted topic renewed each period, and the evidence a door takes, and the reclaim of closed sheets' stamps to the pool (Go only) |
| `verify` | The refusal vocabulary, SPV verdicts on one transaction, and the carrier check a reader runs |
| `homelock` | The lock an application takes on its home (identity, coin, spend state): a flock that excludes other processes on the host, and a lease file that refuses another host on a shared file tree until it is told to take the home |
| `termsafe` | Text someone else wrote, filtered before it reaches a terminal, and the same rules checked before a producer publishes text |
| `sanitize` | The renderer filter: four ordered character rules over a pinned Unicode 15.1 emoji table, which a terminal and a web renderer apply alike before they show text someone else wrote |
| `goldentest` | Test helpers: a fixed key, hex and transaction parsing that fail the test, and a stub chain tracker |
| `testchain` | A local stand-in chain for tests: it mines what it is sent and serves a node's RPC and asset API, a broadcaster, an ingress, a header source and a chaintracks v2 service ([docs/devchain.md](docs/devchain.md)) |

The TypeScript package under [ts/](ts/), `@lightwebinc/bcommon`, holds the
twins an overlay topic manager or lookup service needs, tested against the
same vectors as the Go packages. It has three entry points:

| Entry point | What it provides |
|---|---|
| `@lightwebinc/bcommon` | Deterministic CBOR, the record reader, store refs entries, the reader's BRC-42 derivation, PushDrop reading and field signatures, the funding decode, the carrier check, the BEEF a mined token is admitted in, byte-leaf RFC 6962 roots and compact paths, the CHIRP codec and closure check, the renderer filter, the writer (funding lock, carrier and self-paying sweep through a BRC-100 wallet), WhatsOnChain as a node view (who spent an output, a proof, a raw transaction), `HeaderTracker` (block headers over a header source's native routes, every answer bounded), and the overlay engine interfaces a module satisfies. It imports nothing but its peer `@bsv/sdk` and nothing from `node:`, so a browser can load it as well as a host |
| `@lightwebinc/bcommon/host` | For Node: what an overlay host module runs beside the engine when it answers questions itself. The terms route (`LookupFront`: BRC-104 server side, BRC-105 priced questions, the terms document and price list), its hardening (handshake budgets checked before any signature work, per-session response budgets, replay refusal, bounded sessions), the payee ledger as a host writes and reads it, the Go `payee` package's lines byte for byte, and payment acceptance over arcade and the node, and a module's block headers over a header source's native routes (`HeaderTracker`, `readCapped`) |
| `@lightwebinc/bcommon/testing` | Test helpers for Node: a counting host, restore rows and storage, BEEF built as the engine builds it, a minter over a test key, and a simulator that calls a lookup service in the engine's order; `TestNetwork` and `serveNetwork` (arcade and the node's asset API in memory and over HTTP, for payment-acceptance tests), and `bundleRefusals` (what a host module's bundle step refuses in esbuild's metafile) |

What a host module built on `@lightwebinc/bcommon/host` serves, and how an
operator runs it (the terms route, its budgets, payment acceptance, the state
directory and its backup), is in [docs/host-module.md](docs/host-module.md).

## devkit: development and test tooling

`github.com/lightwebinc/bcommon/devkit` is a separate module in this
repository, tagged `devkit/vX.Y.Z`. It is not the library: an application
imports it only from its tests and its development commands, and it may own
what a command owns (flags, signals, the process's streams). It holds
`devchain` (an application's local stand-in chain command over `testchain`,
with a journal, `devchain fund` to pay a BRC-100 wallet its coin and, as an
option, throwaway certificates), `vectors` (the
golden-vector writer and checker an application's `cmd/vectors` runs) and
`paidhost` (a stand-in for a host's priced terms route over BRC-104 and
BRC-105, parameterized by the application's lookup service).
Its commands' flags are in [devkit/README.md](devkit/README.md).

## Install

Go, pinned to an exact tag. Use the latest release, listed in
[docs/versioning.md](docs/versioning.md); the examples below show v0.69.0:

```bash
go get github.com/lightwebinc/bcommon@v0.69.0
```

TypeScript: the package is packed from the same tag and vendored, so the
application's lockfile pins its bytes, and the application supplies the
`@bsv/sdk` peer at the exact version the package names:

```bash
git clone --depth 1 --branch v0.69.0 https://github.com/lightwebinc/bcommon
cd bcommon/ts && npm ci && npm pack    # writes lightwebinc-bcommon-0.69.0.tgz
# in the application, with the tarball copied to vendor/
npm install ./vendor/lightwebinc-bcommon-0.69.0.tgz @bsv/sdk@4.1.2
```

## Usage

A record body in canonical CBOR, its RFC 6962 commitment, and the key a
reader expects the record's output to be locked to, from the producer's
identity key alone:

```go
import (
	"crypto/sha256"

	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/commit"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// A placeholder: an application registers its own in docs/registry.md.
var record = pushdrop.Derivation{
	Protocol: wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: "example app"},
	KeyID:    "record",
}

body, err := cbor.Encode(cbor.Map{{Key: "name", Val: "example"}})
root := commit.Root([][32]byte{sha256.Sum256(body)})
key, err := record.ExpectedLockingKey(identity) // identity is an *ec.PublicKey
```

The same derivation on the TypeScript side, in a topic manager:

```ts
import { readerLockingKey } from '@lightwebinc/bcommon'

const key = readerLockingKey([1, 'example app'], 'record', identityHex)
```

### Mainnet and testnet

The library works on BSV mainnet and testnet with no infrastructure of
your own: `headers.New("woc:main")` checks proofs against WhatsOnChain
headers (with proof of work checked), `nodeapi.ParseChain("woc:main", ...)`
reads transactions, proofs and spends from WhatsOnChain, and
`publish.ParseSettler("arcade:main", ...)` broadcasts through GorillaPool's
public arcade (`test` for testnet throughout). A node, block-headers-service
or a self-hosted arcade replaces any of them by configuration. An
application's coin comes from its user: the wallet prints its fund address,
the user pays it from their own wallet, and the application imports the
payment from the BEEF the user's wallet hands over or by txid once it is
mined, or it hands funding to a BRC-100 wallet the user already runs.
[docs/examples.md](docs/examples.md#fund-a-wallet-on-mainnet-or-testnet)
shows both. The coinbase helpers (`bwallet.FundFromCoinbase`,
`bwallet.Rescan`) work only on a regtest chain you run, for development and
tests.

[docs/examples.md](docs/examples.md) also walks through deriving and
decoding a PushDrop lock, building a funding tree and a carrier, verifying a
carrier from a BEEF, guarding a proof, RFC 6962 proofs, stores and CBOR,
reading an application record, admitting a mined token from its BEEF,
committing to a key and wrapping it, paying fees and minting the next
funding tree as a producer, and filtering text for a terminal. Those Go
examples are `Example` tests that `go test` compiles and checks, on an
in-process test chain.

## Documentation

- [Architecture](docs/architecture.md): the package layers and import graph, what each package owns, the parse-and-guard rule, application-supplied constants, and the Go and TypeScript twins
- [Configuration](docs/configuration.md): the caller-supplied parameters and option structs, the defaults, and the values frozen once used on chain
- [Host module](docs/host-module.md): what a host module built on the library serves, and the settings an operator gives it
- [Examples](docs/examples.md): funding a wallet on mainnet or testnet, then task-by-task how-to backed by compiled example tests
- [Registry](docs/registry.md): the derivation protocols, tags, record magic, topics and baskets that applications built on bcommon have chosen, so that no two collide
- [Bindings](docs/bindings.md), [context keys](docs/context-keys.md) and [principal](docs/principal.md): the text form a service under a domain name is bound in, the key derived for one context and a wallet's organization of one
- [devchain](docs/devchain.md): the local stand-in chain, its routes and its headers
- [Vectors](docs/vectors.md): the tests compare the library's output byte for byte with vectors from an independent generator
- [Dependencies](docs/dependencies.md): the one direct dependency and why its version is exact
- [Versioning](docs/versioning.md): exact tags, one tag for both languages, and what a v0 minor may change

## Requirements

Go 1.27.2 or later, and github.com/bsv-blockchain/go-sdk pinned at exactly
v1.7.11, the library's only direct dependency. See
[docs/dependencies.md](docs/dependencies.md). The TypeScript package needs
Node 24 and `@bsv/sdk` 4.1.2 exactly, as a peer; `make ts-test` builds and
tests it, and nothing in the Go build needs Node.

## Build and test

```bash
make verify     # formatting, vet, the dependency rule, licenses, vectors, devkit, build, tests
make ts-test    # the TypeScript package: type-check, build, tests (Node 24)
```

Every Go target runs with `GOWORK=off`, so what is checked is what a tag ships.

## License

Apache-2.0 ([LICENSE](LICENSE)). Third-party notices are in
[NOTICE](NOTICE) and [LICENSE-THIRD-PARTY](LICENSE-THIRD-PARTY).
