# The principal: borg's organization of one

`principal` gives every b-app the same identity root: the wallet's
organization of one in borg. An application calls `Ensure` at start and
`Record` for each unit it publishes. Neither waits on a block or a host.

The record bytes, the signing and the hosts are borg's. This package holds
the rules, the files in the application home and the local queue. It talks
to borg through the `Chain` interface, which borg's client implements.

## Keys and hall

| Key | Made from |
| --- | --- |
| Root | the context key `borg/principal/<name>` ([context-keys.md](context-keys.md)) |
| Recovery (default) | the context key `borg/recovery/<name>`; borg's tooling offers to replace it with a key kept apart |
| Device, wallet shared with the root | a key generated on the device and kept in the application home; the seed cannot make it |
| Device, its own wallet | the context key `borg/member/<org>` of that wallet, `<org>` the organization's root key |

`<name>` is one label segment, `default` when the application names none.

The hall is `org_<suffix>`. The suffix is 10 letters from the wallet's HMAC:

| Argument | Value |
| --- | --- |
| `protocolID` | `[2, "borg principal hall"]` |
| `keyID` | the principal's name |
| `counterparty` | `self` |
| `data` | `borg principal hall v2` and one line feed (0x0a) |

Each byte of the 32 in order maps to `a` + (byte mod 26); bytes 234 to 255
are skipped, so every letter is equally likely. When 32 bytes give fewer
than 10 letters, the next HMAC is over the previous 32 bytes, with the same
protocol, key id and counterparty. A restored wallet derives the same hall.
An observer who has only the root's public key cannot derive it.

### Frozen

A change to any of these moves every derived hall, and a restored wallet
would no longer find its organization. Vectors:
`principal/testdata/principal-v2.json`.

| Item | Value |
| --- | --- |
| Protocol | security level 2, `borg principal hall`; key id the name; counterparty self |
| HMAC data | `borg principal hall v2` and one line feed (0x0a) |
| Mapping | each byte in order, 234 to 255 skipped, to `a` + (byte mod 26), until 10 letters |
| More bytes | each further HMAC is over the previous 32 bytes, same protocol, key id and counterparty; at most 32 rounds |
| Hall | `org_` and the suffix |
| Labels | `borg/principal/<name>`, `borg/recovery/<name>`, `borg/member/<org hex>`; default name `default` |
| Equal state | of two chains with equal members and tokens, the lower origin (bytewise) ranks higher |
| Grid turn | a device commits at the grid point plus its position among the signers, counted from 0 in signer order |

The pairing code's text (`<hall> <origin hex>`) is a display form and is not
frozen.

## First use

`Ensure` derives the keys and the hall, reads or makes the device key, and
returns. `DeviceKey` is the device key's private half, for a tool that
signs as the device (borg's index verbs hold it for a rebuild): a secret,
never logged, and nil whenever `Device` is. The background run
(`Options.Interval`, or the caller's `Step`) then does the following:

1. A device with an organization stored in its home uses it.
2. Otherwise it asks hosts for the chains under its root key in its hall.
   It believes an answer only when at least two hosts gave it (`MinHosts`).
   - If any open chain exists, it joins the one with the most state. "Most
     state" means the most members, then the most tokens; a tie goes to the
     lower origin, so every device ranks the same chains alike. Joining
     means being admitted under the root.
   - If there are none, it mints a new chain.
3. On each later run, it may close a chain by itself only if:
   - the chain is still in first-use state,
   - its first token is at least 6 blocks deep, and
   - it ranks below the best open chain.

   If that chain is the device's own, the device moves to the best one
   first. Any other chain under the key raises a `Notice`, once. Only the
   person can close it, through borg's tooling.
4. If another device closed the chain this device used, the device looks
   again. If nothing open is left, it mints.

A chain that hosts don't list, including the device's own, is never acted
on. A late answer can raise a notice; it can't cause a closure of anything
beyond first use.

## Pairing

A device with its own wallet derives a different hall. To join, the person
carries the code `<hall> <origin hex>` (`Code`) from a device that has the
organization, and calls `Pair` before `Ensure`. `Pair` keeps what the
home already holds, and refuses a home that already uses another
organization. The first `Step` reads the organization's root key through
`Chain.Root`, keeps it, and makes the member key from it; `Ensure` waits on
no host, and a later `Ensure` makes the member key from the kept root
through the wallet alone. The device shows that key (`Device`) for the root to admit, and
until the root does, a `not-a-signer` notice says so once. A root key that
later changes (a handover or a recovery) raises a `root-changed` notice and
is not followed: the member key stays the one the old root admitted. A paired device
never mints or closes anything. The same code, kept with a wallet's backup,
is how a wallet that received the organization finds it again.

## The index queue and the grid

`Record` checks an entry against the page record's bounds, appends it to the
queue in the application home, syncs the file to disk, and returns. The
queue is JSON lines, at most 4,096 entries (`ErrQueueFull`). A torn last
line, from a crash in the middle of an append, is left out and cut off
before the next append; any other line that does not parse is an error.

The committer passes entries to `Chain.Commit`:

- only entries queued before the latest grid point (a height that is a
  multiple of 36), and
- only once the tip is at that grid point plus the device's position among
  the signers, counting from 0.

Devices therefore sign in different blocks. Entries are deduplicated by
(app, unit), the latest kept, and sorted by app then unit before each
commit, and in the committed copy. An entry queued before any tip
was known is stamped with the first tip the committer sees, and waits for
the next grid point. Committed entries are kept in the home, so `Recommit`
can commit them again after a resume or a recovery.

## Files in the application home

| File | Holds |
| --- | --- |
| `borg-principal-<name>.json` | the hall, the origin, the device key (wallet shared with the root), whether the device was paired, and a paired organization's root key as first read |
| `borg-queue-<name>.json` | the queue, one JSON entry per line |
| `borg-index-<name>.json` | the entries this device committed |

Each file has mode 0600 and is replaced whole. Use an application home from
one host at a time.
