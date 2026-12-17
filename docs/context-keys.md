# Context keys

A context key is a key made for one context (a zone, a site, a bucket, a
membership, a public name) from a BRC-100 wallet, so that what a principal
publishes in one context cannot be tied to what it publishes in another, or
to its wallet's identity key, by anyone but the principal. The package is
`contextkey`.

Everything in the "Frozen" section is fixed at first publication (bcommon
v0.49.0). A change to any of it makes different keys and strands every unit
already published.

## How a key is made

1. The application builds the context's label (grammar below).
2. It asks the wallet for one HMAC (BRC-100 `createHmac`):

   | Argument | Value |
   | --- | --- |
   | `protocolID` | `[2, "bstack context key"]` |
   | `keyID` | `"1"` |
   | `counterparty` | `"self"` |
   | `data` | the bytes of `"bstack context key v1\n"` followed by the bytes of the label |

3. The 32 bytes of the HMAC, read as a big-endian number, are the context's
   private key on secp256k1. A value of zero, or one not below the curve's
   order, is refused (`ErrNotAKey`); no retry is defined.
4. The context's public key is what records name. Locks, signatures and
   further derivations under the context are made from it as each
   application's specification says (BRC-42 from the context key as the
   root).

The wallet makes the key again from the same label, so nothing about a
context key needs a backup beyond the wallet's own. The process that asked
holds the key in memory for as long as it runs; the package writes it
nowhere.

## Frozen

| Item | Value |
| --- | --- |
| Protocol | security level 2, name `bstack context key` |
| Key id | `1` |
| Counterparty | self |
| Message | `bstack context key v1` and one line feed (0x0a), then the label, UTF-8 |
| Key | the HMAC's 32 bytes as the private scalar, big-endian |

### Label grammar

```text
label   = segment 1*7( "/" segment )        ; 2 to 8 segments, 1024 bytes at most
segment = alnum [ *253( alnum / "." / "_" / "-" ) alnum ]  ; 1 to 255 bytes
alnum   = %x61-7A / %x30-39                 ; a-z, 0-9
```

The first segment names the application, the second the kind of context,
and the rest name the unit. A domain name without its last dot is one
segment, and so is a key in hexadecimal. A label is compared byte for byte: an
application lowercases a name before it builds a label.

Each application lists the labels it uses in its own specification; the
first segment keeps two applications from meeting. For example,
`bdns/zone/example.com` is the publisher key of one zone's chains.

## Test vectors

Root private key (the wallet's): `00...01` (32 bytes, the number one).

| Label | Context public key |
| --- | --- |
| `bdns/zone/example.com` | `0331939f98e065a5b79990fb809811e3300c43b52f851a7f172003e94189528be2` |
| `bweb/site/shop` | `03fcdf10ab037cf57c6efcff7e72c1bac55caa9e5b0cc4e87f345df03141da0778` |
| `borg/member/87610e722b958af4eaf2c697a4b2088ec51c6a52e9b626852410ea1492e8b255` | `02658b22e3f4f0aef886b7fa2ca3488b2cdd8990e49fcff257451c0aa5554e5d94` |
| `bfinger/face/example.com/alice` | `03fd9acf823053c570cce2e6f088f8d9f3b4664507da1bd94890376ef21cc7ef93` |
| `borg/principal/default` | `0288d2c1bd4b89fcdabe264f759d7796e8f9a1b978567df2bb635fa1320bb89ca0` |
| `borg/recovery/default` | `02124580690c4c1206493eb4b548284310d374ccd781511d3029d03a1755205620` |

`contextkey`'s tests hold these.

## borg's labels

borg uses three kinds of label (`contextkey.BorgPrincipal`, `BorgRecovery`,
`BorgMember`):

| Label | The key of |
| --- | --- |
| `borg/principal/<name>` | a principal's root: the organization of one's root key |
| `borg/recovery/<name>` | the principal's default recovery key |
| `borg/member/<org>` | a member key for the organization whose root key is `<org>`, compressed, in hex |

`<name>` is one segment; `default` when the application names none. The
principal's hall is derived by its own HMAC ([principal.md](principal.md)).

## Keys made before this package

bdns made its publisher key the same way under its own names (protocol
`[2, "bdns publisher"]`, key id `1`, message `bdns publisher key v1`).
`contextkey.From` takes a protocol, key id and message and reproduces such
a key bit for bit; a home made that way keeps its key. For the vector root
that key is
`031dc6ec3f3d1b2ad4a1de533c75482a14bf5cda95b8bd55f04ada236dd6d6e587`.

## What each party learns

| Party | Learns |
| --- | --- |
| The wallet | that the application asked for an HMAC under this protocol, and the label (it is the HMAC's data) |
| A host or an observer of the chain | the context's public key, and nothing that ties it to another context or to the identity key |
| Someone who obtains one context's private key | that context only: not the root, and no other context |

A principal that wants to show two of its keys belong together signs a
statement with both; nothing here does that for it.
