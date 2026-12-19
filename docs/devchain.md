# The local chain: testchain and devchain

`testchain.Chain` is a chain in the process that mines what it is sent.
devkit's `devchain` serves one over HTTP, for trying an application on a
laptop. Nothing it mines is money, and its proofs mean nothing outside it.
Its settings are in [configuration.md](configuration.md#test-chain-testchainchain),
the command's flags in [devkit/README.md](../devkit/README.md#devchain).

## Routes

| Route | Speaks as | Used by |
| --- | --- | --- |
| `POST /rpc` | a node's JSON-RPC: `generatetoaddress`, `sendrawtransaction`, `getinfo` | `nodeapi`, `devchain fund` |
| `GET /api/v1/...` | a Teranode asset API: `tx/`, `txmeta/`, `utxos/`, `merkle_proof/`, `block/`, `header/`, `blocks`, `bestblockheader/json` | `nodeapi`, `chainview` |
| `POST /arcade/tx`, `GET /arcade/tx/{txid}` | an Arcade broadcaster: Extended Format in, status out, `MINED` with `blockHeight`, `blockHash` and `merklePath` | `publish.Arcade`, a wallet-toolbox wallet |
| `GET /v1/tip`, `GET /v1/root/{height}` | an overlay bridge's native header routes | `headers` (native) |
| `GET /chaintracks/v2/...` and `GET /arcade/chaintracks/v2/...` | a chaintracks v2 service, below | a wallet-toolbox wallet, `headers` (`chaintracks:`) |

## Headers

Every height up to the tip has an 80-byte header, and its hash is the
block's hash on every route above. A header above the start height names
the one before it and carries the root of the block mined there; the
headers at or below the start height are empty stand-ins whose previous
hash and root are zero. Each header claims regtest's work (bits `207fffff`)
and its nonce is the first that meets it, so a reader that checks proof of
work, as `headers` does, takes it. The time is `GenesisTime` plus ten
minutes a height, so the same chain has the same headers every run and a
replayed journal answers the hashes a wallet already holds.

The asset API's `header/{hash}/json` and `bestblockheader/json` answer a
header's six fields (`version`, `previousblockhash`, `merkleroot`, `time`,
`bits`, `nonce`) beside its `hash` and `height`, as a Teranode node does,
so a reader that hashes them before it trusts the hash (`nodeapi`'s
`Header.Check`, which a spend source's best block goes through) reads the
devchain as it reads a node.

## The chaintracks v2 service

The routes a wallet-toolbox wallet's chaintracks client (go-chaintracks
`client.Client`) calls, in bheaderd's shapes, under both prefixes. Arcade's
place for it is `<arcade>/chaintracks/v2`, so a wallet on network `tstn`
needs only its Arcade URL, `<chain>/arcade`.

| Route | Answer | The client's call |
| --- | --- | --- |
| `/tip` | a header object, `X-Block-Height` | `GetTip`, `CurrentHeight` (the wallet's tip and height) |
| `/header/height/{height}` | a header object; 404 above the tip | `GetHeaderByHeight`, `IsValidRootForHeight` (a proof's root, a mined payment's block) |
| `/header/hash/{hash}` | a header object; 404 for a hash the chain has not answered | `GetHeaderByHash` |
| `/height` | `{"height"}` | `headers` with `chaintracks:` |

A header object is
`{"version", "previousHash", "merkleRoot", "time", "bits", "nonce", "height", "hash"}`,
hashes in display hex. A malformed height or hash is 400.

Not served, because the wallet does not call them: `/network`, `/headers`,
the `.bin` forms, and the event streams `/tip/stream` and `/reorg/stream`
(the toolbox subscribes to them only from `StartBackgroundServices`, which
a wallet such as bfinger's `walletd` does not call; the wallet asks
`/tip` instead).

## Funding a wallet: `devchain fund`

```console
$ devchain fund -chain http://127.0.0.1:8080 -wallet http://127.0.0.1:3301 -sats 100000000
paid 100000000 sat to the wallet of 02… in 3200…, mined at height 801; the wallet took it
```

`fund` mines a block reward to a key made for this one payment, mines
until it is mature, pays `-sats` of it to a key derived for the wallet's
identity key by BRC-29, and hands the wallet the mined payment as Atomic
BEEF with its proof (`internalizeAction`, protocol `wallet payment`). The
rest of the reward is left as the fee. Each run mines 101 blocks.

Why this way:

- **The wallet's own way in.** A BRC-29 payment through `internalizeAction`
  is how any BRC-100 wallet takes coin from someone else, so the wallet
  holds an ordinary spendable output in its default basket, checked
  against the chain's headers as any payment is. Nothing in the wallet is
  special to the devchain.
- **Through the RPC.** Every step that changes the chain is a call to
  `/rpc`, so a chain run with `-journal` replays the payment on restart.
- **Nothing kept.** The paying key lives for one run, so there is no faucet
  key or state file to keep, and a run cannot leave a faucet half spent.

`-wallet` takes the wire (`http://127.0.0.1:3301`, bfinger's `walletd`) or
a desktop wallet's JSON interface (`json+http://127.0.0.1:3321`), loopback
only. `Fund` is the same as a function, for a test.

## A wallet-toolbox wallet on the devchain

```console
$ devchain -listen 127.0.0.1:8080 &
$ walletd -network tstn -arcade http://127.0.0.1:8080/arcade &
$ devchain fund -wallet http://127.0.0.1:3301
```

The wallet then broadcasts to `/arcade/tx`, the chain mines each
transaction as it takes it, and the wallet's monitor collects the proof
from `/arcade/tx/{txid}` and marks the action completed at its next proof
check (a minute). A chain run with `-journal` also keeps each transaction
the broadcaster took, as the same transaction sent by RPC, so a chain
restarted from its journal holds what the wallet spent as well as what
`fund` paid.
