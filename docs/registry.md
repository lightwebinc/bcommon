# Tag and protocol registry

Applications built on bcommon put identifiers of their own on chain, into
wallets and onto overlay hosts: a derivation protocol and its key ids, the
tag a PushDrop output or an `OP_RETURN` payload starts with, a record's magic
bytes, overlay topic and lookup service names, and wallet basket names. The
library takes all of them as parameters and never chooses one. This file is
where they are chosen, so that no two applications collide.

A collision is not cosmetic:

- Two applications deriving under the same protocol name and key id derive
  the same keys from the same identity. A wallet signing for one signs for
  the other, and each reads the other's outputs as its own.
- Two applications starting outputs with the same tag are indistinguishable
  to a topic manager. A host admits the other application's outputs, or
  refuses its own as malformed, and a kill switch that watches for a spent
  funding output fires on the wrong spend.
- Two applications naming the same topic or lookup service on one host mount
  over each other.
- A shared basket name mixes two applications' coin in every wallet that
  holds both.

Every identifier below is frozen once an application has committed to it on
chain: records and outputs already written are verified against it for as
long as anyone reads them. Changing one after that is a new identifier, never
an edit.

## Rules

- **Protocol names** are BRC-43 protocol ids: at least five characters of
  lowercase letters, digits and single spaces. go-sdk refuses a shorter name
  at derivation time, so a four-letter application name needs a longer
  protocol name. The security level is part of the id: `[1, "name"]` and
  `[2, "name"]` are different protocols.
- **Key ids** are the application's own within its protocol name. Record them
  here when they are fixed strings, and describe their shape when they are
  derived per object.
- **Tags** are a two-byte ASCII prefix owned by one application, followed by
  one type byte the application assigns (`bf` `0x01`, `bf` `0x02`, ...). A
  prefix is registered once and every type under it belongs to that
  application. `OP_RETURN` payload tags follow the same rule at their own
  length.
- **Record magic** is the application's tag prefix, a letter and a version
  byte, so it cannot be mistaken for another application's record.
- **Topics and lookup services** are `tm_<name>` and `ls_<name>`, with a name
  derived from the application's. An application topic that more than one
  independent user can create MUST carry entropy: a random suffix of
  letters, chosen once when the topic is created, so that unrelated users
  cannot collide on a shared object plane. Names follow BRC-87: lowercase
  letters and underscores only, no leading, trailing or doubled underscore,
  and at most 50 characters, suffix included. A reader never identifies such
  a topic by its readable part alone; it holds the whole name, suffix and
  all. A topic for one unit of an application (a site, a zone) may instead
  be named by an identifier derived from the unit itself, `tm_<name>_<id>`:
  the identifier is the entropy, nobody chooses it, and whoever holds the
  unit's identifier derives the name. Such a name still follows BRC-87
  unless the application's entry records a departure and the reason for it.
- **Baskets** start with the application's name.
- **Certificate types** are BRC-52 type ids, made by BRC-169 section 4.5's
  rule: the standard base64 of SHA-256 of a derivation string. The string
  starts with the application's name, names the certificate and ends with a
  version (`"<application> <certificate> v1"`), so two applications cannot
  derive one type, and a change to a certificate's field names or meanings is
  a new string and so a new type (BRC-52 gives one type one set of field
  names and meanings). Record the string and the type it derives.
- **Domain strings** are fixed strings an application hashes into an
  identifier or a key, so that a hash made for one purpose is never one made
  for another. A domain string starts with the application's name, names
  what it derives and ends with a version (`"<application> <purpose> v1"`).
  Record each one: two applications hashing the same string over the same
  inputs derive the same identifier.
- **Permission service labels** are the `service` part of a permission in
  borg's policy grammar (borg `docs/spec.md` section 5A.2): one lowercase
  label of at most 16 characters that an application claims, so that two
  applications cannot mean different things by one permission. An application
  that is asked for permissions registers its label here with its other
  names, and its own specification fixes the actions and resources it reads
  under that label.
- **Binding labels** are the `_<label>` a service is bound under in a
  zone's record set (`_bweb.www TXT "v=bweb1 site=..."`). Their own
  registry, with each label's fields, is [bindings.md](bindings.md) and
  package `binding`: a label is registered there, never only here.
- **Borrowed protocols** are protocols another specification defines and an
  application uses as written, such as a BRC's own derivation. They are not
  the application's and are not registered to it; a note under the
  application records the use, so that a reviewer can see two applications
  sharing one on purpose.

An application registers its identifiers here before it freezes its contract,
in the same change that adds them to its code, and a reviewer checks the new
rows against every existing one.

## Registered

### bfinger

A finger directory: an identity's record, committed on chain by a mined state
token and served by overlay hosts. **Frozen** (committed on chain).

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "bfinger"]` | Every bfinger derivation |
| Key id | `profile` | The state token's lock |
| Key id | `record` | The record carrier's lock and field signature |
| Key id | `fund` | The embedded wallet's funding key |
| Tag | `bf` `0x01` | State token (`[tag, commitment]`) |
| Tag | `bf` `0x02` | Funding-tree output |
| Tag | `bf` `0x03` | A private store's anchor output |
| Record magic | `bfr` `0x01` | Committed record, version 1 |
| Topic | `tm_finger` | Topic manager for tokens, carriers and funding outputs |
| Lookup service | `ls_finger` | Lookup by identity key and by carrier |
| Baskets | `bfinger fund`, `bfinger record funding`, `bfinger state`, `bfinger kill tombstone` | Wallet baskets |
| Protocol | `[1, "bfinger anchor"]`, key id `anchor` | The lock and signature of a private store's anchor, the deliverer's (counterparty anyone) |
| Protocol | `[1, "bfinger seal"]`, key id `originator` | The originator's signature on a sealed store's head (counterparty anyone) |
| Protocol | `[1, "bfinger release"]`, key id `release`; `[2, "bfinger release"]` | A release envelope's signature, and its cipher between the two parties |
| Protocol | `[1, "bfinger delivery"]`, key id `delivery`; `[2, "bfinger delivery"]` | A delivery envelope's signature, and its cipher between the two parties |

### bgateway

**Reserved.** These identifiers are taken, so that no other application
uses them; what each is for is the application's own.

| Kind | Value |
|---|---|
| Protocol | `[1, "ip gateway"]` |
| Key ids | `flow`, `fund`, `batch`, `grants` |
| Tags | `gw` `0x01`, `gw` `0x04` |
| Record magic | `gwr` `0x01`, `gwr` `0x02`, `gwf` `0x01`, `gwt` `0x01`, `gwg` `0x01`, `gwo` `0x01` |
| Basket | `bgateway fund` |

The prefix `gw` is registered to bgateway; `bg` is not assigned.

### bflow

**Reserved.** These identifiers are taken, so that no other application
uses them; what each is for is the application's own.

| Kind | Value |
|---|---|
| Protocol | `[2, "metered channel"]` |
| Key ids | `<channel id> ...`: derived per channel, each starting with the channel's id |
| Commitment token payload tag | `MCH`, version `0x03` |

### blogs

A distributed logging application.
**Provisional** until its first publish (not yet committed on chain;
assigned here).

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "blogs"]` | Every blogs derivation |
| Key id | `batch` | The batch carrier's output, its field signature, and funding outputs |
| Key id | `anchor` | The anchor token's lock |
| Key id | `fund` | The embedded wallet's funding key |
| Tag | `bl` `0x01` | Anchor token |
| Tag | `bl` `0x02` | Funding-tree output |
| Record magic | `blb` `0x01` | Batch record, version 1 |
| Record magic | `bla` `0x01` | Anchor record, version 1 |
| Topics | `tm_log_<name>_<suffix>` | One topic per log stream; `<suffix>` is 10 random lowercase letters chosen when the stream is created |
| Lookup service | `ls_log` | Lookup service for log streams |
| Baskets | `blogs fund`, `blogs batch funding`, `blogs anchor`, `blogs kill tombstone` | Wallet baskets |
| Context label | `blogs/stream/<stream>` | The context key ([context-keys.md](context-keys.md)) a stream made from blogs v0.10.0 on is produced under: its records, trees, anchors and sweeps (blogs `docs/spec.md` section 6.1) |

blogs owns the `tm_log_` topic namespace: no other application names a
topic that starts with it. A stream's topic carries entropy under the rule
above, because anyone can create a stream; with `tm_log_`, the separating
underscore and the suffix taking 18 characters, `<name>` has at most 32.

### bbox

A message box replicated by overlay hosts: encrypted envelopes and signed
receipts, each on an unmined carrier.
**Provisional** until its first publish (not yet committed on chain;
assigned here).

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "bbox message"]` | Every bbox derivation (`[1, "bbox"]` is under five characters and cannot derive) |
| Key id | `envelope` | The record output of every carrier (envelopes and receipts), its field signature, and funding outputs |
| Key id | `signature` | The BRC-169 envelope signature carried in an envelope's content |
| Key id | `fund` | The embedded wallet's funding key |
| Tag | `bb` `0x02` | Funding-tree output |
| Record magic | `bbe` `0x01` | Envelope record, version 1 |
| Record magic | `bbr` `0x01` | Receipt record, version 1 |
| Topics | `tm_bbox_<name>_<suffix>` | One topic per office; `<suffix>` is 10 random lowercase letters chosen when the office is created |
| Lookup service | `ls_bbox` | Lookup service for every office on a host |
| Host route | `<base>/ls_bbox/terms` | The host terms document for priced questions |
| Basket | `bbox fund` | Wallet basket (the only one bbox uses) |
| Context labels | `bbox/office/<office>`, `bbox/from/<recipient key, compressed, hex>` | The context keys ([context-keys.md](context-keys.md)) of an office, which its owner receives and acknowledges as, and of a relationship, which a sender writes to one recipient from (bbox `docs/spec.md` section 6.5) |

The Go form of these values and of bbox's records is bcommon's `boxrec`
package, so that another application writes to an office with the same
code (bbox `docs/spec.md` is the normative text).

The prefix `bb` is registered to bbox. `0x65` and `0x72` are never assigned
as tag type bytes under it, because `bb` `0x65` and `bb` `0x72` are the
first three bytes of the record magics `bbe` and `bbr`.

bbox owns the `tm_bbox_` topic namespace: no other application names a topic
that starts with it. An office's topic carries entropy under the rule above,
because anyone can create an office; with `tm_bbox_`, the separating
underscore and the suffix taking 19 characters, `<name>` has at most 31.

### borg

People and organizations replicated by overlay hosts: an organization is one
chain of mined tokens that commits to its membership grants (BRC-52
certificates), policy records, group records and sealed index pages, each on
an unmined carrier issued by the root key or by a signer the root names.
Version 2 of the contract (borg `docs/spec.md`); version 1 records are not
admitted by any host.
**Frozen** as of borg v0.14.0, the first release of version 2, which
applications publish against (beefcat v0.8.0's group wraps are sealed to a
borg group's receiving key). A change is a new identifier or a new record
version (borg `docs/frozen.md`).

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "borg organisation"]` | Every borg derivation (`[1, "borg"]` is under five characters and cannot derive) |
| Key id | `org` | A token output's lock (the root's key, and each signer's key in the multisignature branch) and the token's field signature |
| Key id | `anchor` | The anchor output of a root token: only the root key spends it |
| Key id | `recover` | The recovery anchor output of a root token, and a recovery token's field signature: only the recovery key spends it |
| Key id | `carrier` | Every carrier's record output and field signature, and the outputs of the one kind of funding tree that funds carriers, under the carrier's issuer |
| Key id | `chain` | The outputs of funding trees that pay for a chain's first token; never a carrier's. The outpoint a chain's first token spends is the organization's origin |
| Key id | `custody` | The custody key: a member key derived from the root key, which the tooling keeps in every group, so every epoch key is wrapped to it like any member's. A BRC-100 wallet decrypts only as its identity key, so the root's wallet opens such a wrap only where the root issued it; one another key issued opens only with the root's private key itself. The tooling begins its epochs with the root (borg `docs/spec.md` 11.5). Hosts report a group that lacks the current root's custody key or holds an earlier root's; no reader rule reads it |
| Key id | `fund` | The embedded wallet's funding key (tooling; no record or rule reads it) |
| Protocol | `[1, "borg verdict receipt"]`, key id `receipt` | The signature on a version 2 verdict receipt (borg `docs/spec.md` section 17.1): the deciding service's wallet signs SHA-256 of the receipt record. Security level 1, counterparty anyone, so a checker derives the key from the receipt's `by` alone. Not version 1's `[1, "authz decision"]` |
| Protocol | `[2, "borg principal hall"]` | The HMAC a wallet derives a principal's hall suffix from, key id the principal's name, counterparty self, data `borg principal hall v2` and a line feed (bcommon `principal`, [principal.md](principal.md)). Frozen there, with its vectors |
| Tag | `bo` `0x01` | Token output, first field |
| Tag | `bo` `0x02` | Funding-tree output |
| Tag | `bo` `0x04` | Anchor output |
| Tag | `bo` `0x05` | Recovery anchor output |
| Record magic | `boo` `0x02` | Organization record |
| Record magic | `bom` `0x02` | Membership grant record |
| Record magic | `bog` `0x02` | Group record |
| Record magic | `bop` `0x02` | Policy record: a role definition, a binding, or a binding to another organization's members |
| Record magic | `bow` `0x02` | Epoch-key wrap record |
| Record magic | `boi` `0x02` | Sealed index page |
| Record magic | `bov` `0x02` | Verdict receipt: what one decision of `enforce` rested on, signed by the deciding service |
| Organization name | `[hall, origin]` | The hall and the outpoint (txid then index, 36 bytes) the organization's first token spends. A key names no organization |
| Topics | `tm_borg_<name>_<suffix>` | One topic per hall, shared by many organizations; `<suffix>` is 10 lowercase letters, random or derived by a principal's wallet |
| Lookup service | `ls_borg` | Lookup service for every hall on a host |
| Host route | `<base>/ls_borg/terms` | The host terms document for priced questions |
| Baskets | `borg anchor`, `borg carrier funding`, `borg chain funding`, `borg fund`, `borg chain`, `borg kill tombstone` | Wallet baskets. `borg anchor` holds the current anchor apart from every other coin |
| Certificate type | `KzJ/8GuFwAoQxydDzCOm9JCesu0IOOX5OB9fz8EAvkE=` | A membership grant: base64 of SHA-256 of `"borg membership grant v2"` |
| Context labels | `borg/principal/<name>`, `borg/recovery/<name>`, `borg/member/<org hex>` | The context keys of a principal's root, its default recovery key, and a member key per organization |
| Domain string | `borg index v2` | HKDF info prefix of an index page's sealing key |
| Domain string | `borg group receiving v2` | HKDF info of a group epoch's receiving key: the epoch key is the input, `hall \|\| origin \|\| group \|\| epoch` the salt |
| Permission service label | `borg` | The administration of an organization. A signer holds its `borg/` permissions in the organization record, beside its key, and nowhere else: `borg/admit/grant`, `borg/revoke/grant`, `borg/define/<role>`, `borg/bind/<role>`, `borg/group/<group as 32 hexadecimal digits>`, `borg/index/page`, `borg/drop/signer` (borg `docs/spec.md`). A `borg/` permission in a policy record grants nothing |

The prefix `bo` is registered to borg. `0x67`, `0x69`, `0x6d`, `0x6f`, `0x70`,
`0x76` and `0x77` are never assigned as tag type bytes under it, because `bo`
`0x67`, `bo` `0x69`, `bo` `0x6d`, `bo` `0x6f`, `bo` `0x70`, `bo` `0x76` and
`bo` `0x77` are the first three bytes of the record magics `bog`, `boi`,
`bom`, `boo`, `bop`, `bov` and `bow`. `0x00` is not assigned, and `0x03` (the group token of version 1) is
never assigned again. A record's version is the fourth byte of its magic and
is never in a tag.

borg owns the `tm_borg_` topic namespace: no other application names a topic
that starts with it. A hall's topic carries entropy under the rule above,
because anyone can create a hall; with `tm_borg_`, the separating underscore
and the suffix taking 19 characters, `<name>` has at most 31.

Borrowed, not registered: borg releases epoch keys under BRC-369's
`[2, "keyed content release"]` with key id the standard base64 of
`SHA-256(epoch id || epoch)`, as BRC-369 section 5.2 defines it. Every
BRC-369 implementation shares that protocol; the key id separates each
group's each epoch.

### bcommon

The shared library's own entries, used by every application that links it
rather than by one of them.

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "authz decision"]` | The signature on an authorization decision receipt (`authz`): a service signs what it decided, over which organization token `seq`, and against which grants and policy records. Security level 1, counterparty anyone, `forSelf = true` on the signer's side, so a verifier derives the same public key from the service's identity key alone |
| Key id | `receipt` | That signature's key id |
| Record magic | `azr` `0x01` | A decision receipt, version 1 |
| Tag prefix | `az` | Held by the library for the records it defines itself; no application assigns under it |
| Protocol | `[2, "bstack context key"]`, key id `1` | The wallet HMAC (counterparty self) a context key is made from (`contextkey`, [context-keys.md](context-keys.md)): one key for each context of a principal, tied to the others by the wallet alone |
| Domain string | `bstack context key v1` and a line feed | Begins the data of that HMAC; the context's label follows it |
| Domain string | `bcommon group seal v1` | HKDF info prefix of the group sealing envelope (`groupseal`, tracker R138): a key sealed to a borg group's receiving key. The rest of the info is `len(hall) \|\| hall \|\| origin \|\| group \|\| epoch`, the salt the ephemeral x and the receiving key. No protocol id or key id: the envelope uses no wallet derivation. Frozen: beefcat v0.8.0 first published envelopes (its group wraps), so a change is a new envelope version under a new domain string |
| Domain string | `bcommon group seal v1 ephemeral` | HKDF info prefix of `groupseal.Seal`'s hedged ephemeral scalar (ikm fresh random bytes and the plaintext, salt the receiving key, info this, a counter byte, the context info and the aad). Local to a sealer: no opener computes it, so it may change without a new envelope version |

A decision receipt is the record of an evaluation, never an authority: it
proves what a service decided and from what, and holding one grants nothing
(borg `docs/spec.md` section 16.19).

### bsecret

Secrets replicated by overlay hosts: a vault as a chain of mined tokens, and
each secret version as a keyed object on an unmined carrier, its content key
wrapped to the owner's wallet and under a key derived from a borg group
epoch's key.
**Signed by its owner; provisional** until its first publish (not yet
committed on chain; assigned here).

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "bsecret"]` | Every public bsecret derivation (counterparty anyone) and the funding key |
| Key id | `vault` | A vault token's lock and field signature |
| Key id | `secret` | A secret carrier's record output and field signature, and the outputs of funding trees that fund secrets |
| Key id | `chain` | The outputs of funding trees that pay for a vault's first token; never a carrier's |
| Key id | `fund` | The embedded wallet's funding key |
| Key id | `enroll` | The signature on a machine's join request (`enroll request`), counterparty anyone, so that anyone verifies it from the public key the request names |
| Protocol | `[2, "bsecret self"]` | The self wrap: a content key encrypted to the owner's own wallet, counterparty self |
| Key ids | the standard padded base64 of a content id | One self wrap; derived per secret version, so a wrap is bound to what it carries |
| Tag | `se` `0x01` | Vault token, first field |
| Tag | `se` `0x02` | Funding-tree output |
| Record magic | `sev` `0x01` | Vault record, version 1 |
| Record magic | `ses` `0x01` | Secret record, version 1 |
| Record magic | `sep` `0x01` | Payload (the plaintext a secret's ciphertext holds), version 1 |
| Record magic, reserved | `sev` `0x02`, `ses` `0x02`, `sep` `0x02` | A second record version's vault, secret and payload; written by nothing today, refused by every version-1 reader |
| Topics | `tm_bsecret_<name>_<suffix>` | One topic per crypt, shared by many vaults; `<suffix>` is 10 random lowercase letters chosen when the crypt is created |
| Lookup service | `ls_bsecret` | Lookup service for every crypt on a host |
| Host route | `<base>/ls_bsecret/terms` | The host terms document for priced questions |
| Baskets | `bsecret fund`, `bsecret secret funding`, `bsecret chain funding`, `bsecret chain`, `bsecret kill tombstone` | Wallet baskets |
| Domain string | `bsecret vault id v1` | Hashed into a vault identifier |
| Domain string | `bsecret secret id v1` | Hashed into a secret identifier |
| Domain string | `bsecret epoch wrap v1` | Hashed into the key that wraps a content key under a group epoch |
| Domain string | `bsecret enrollment request v1` | Prefixed, with a newline, to the bytes a machine's join request is signed over |
| Domain strings, reserved | `bsecret vault id v2`, `bsecret secret id v2`, `bsecret epoch wrap v2` | A second record version's identifiers and epoch wrap; nothing derives under them today |

The prefix `se` is registered to bsecret. `0x70`, `0x73` and `0x76` are
never assigned as tag type bytes under it, because `se` `0x70`, `se` `0x73`
and `se` `0x76` are the first three bytes of the record magics `sep`, `ses`
and `sev`. `0x00` is not assigned.

`bs` is not assigned: more than one application's name begins `bs`, so the
prefix would name none of them.

bsecret owns the `tm_bsecret_` topic namespace: no other application names a
topic that starts with it. A crypt's topic carries entropy under the rule
above, because anyone can create a crypt; with `tm_bsecret_`, the separating
underscore and the suffix taking 22 characters, `<name>` has at most 28.

bsecret registers no certificate type: a reader of a vault is a member of a
borg group, and the membership grant is borg's.

Borrowed, not registered: bsecret hashes a content key into its symmetric
key and its commitment under BRC-369 section 2's domain strings,
`metanet keyed content symmetric v1` and
`metanet keyed content commitment v1`, as written; every BRC-369
implementation shares them. It derives nothing under BRC-369's
`[2, "keyed content release"]`: the epoch keys it wraps under were released
under that protocol by borg.

### bchat

**Reserved.** These identifiers are taken, so that no other application
uses them; what each is for is the application's own.

| Kind | Value |
|---|---|
| Protocol | `[1, "bchat"]` |
| Key ids | `message`, `workspace`, `chain`, `fund` |
| Tags | `bc` `0x01`, `bc` `0x02` |
| Record magic | `bcm` `0x01`, `bcw` `0x01`, `bcp` `0x01` |
| Topics | `tm_bchat_<name>_<suffix>` |
| Lookup service | `ls_bchat`, and its routes under `<base>/ls_bchat/` |
| Baskets | `bchat fund`, `bchat message funding`, `bchat chain funding`, `bchat chain`, `bchat kill tombstone` |
| Domain strings | `bchat workspace id v1`, `bchat epoch wrap v1`, `bchat dm v1` |
| bbox plaintext member | `bchat` |
| bbox box | `bchat` |

The prefix `bc` is registered to bchat. `0x6d`, `0x70` and `0x77` are never
assigned as tag type bytes under it, because `bc` `0x6d`, `bc` `0x70` and
`bc` `0x77` are the first three bytes of the record magics `bcm`, `bcp` and
`bcw`. `0x00` is not assigned.

bchat owns the `tm_bchat_` topic namespace: no other application names a
topic that starts with it.

### bstore

Object storage as a market on overlay hosts: a bucket as a chain of mined
tokens committing to its key map, object entries, outcome records and front
statements on unmined carriers for hosts, the object's CHIRP (BRC-167)
pieces on a second topic for storage providers, and hold outputs that pay
providers who hold an object.
**Signed by its owner; provisional** until its first publish (not yet
committed on chain; assigned here).

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "bstore"]` | Every bstore derivation (counterparty anyone) and the funding key |
| Key id | `bucket` | A bucket token's lock and field signature |
| Key id | `chain` | The outputs of funding trees that pay for a bucket's first token; never a carrier's |
| Key id | `entry` | An entry carrier's record output and field signature, and the outputs of funding trees that fund entries |
| Key id | `piece` | A piece carrier's record output and field signature, and the outputs of funding trees that fund pieces |
| Key id | `outcome` | An outcome carrier's record output and field signature, and the outputs of funding trees that fund outcomes |
| Key id | `front` | A front statement carrier's record output and field signature, and the outputs of funding trees that fund them |
| Key id | `hold` | A hold output's lock |
| Key id | `challenge` | The signature of a challenge response |
| Key id | `fund` | The embedded wallet's funding key |
| Tag | `st` `0x01` | Bucket token, first field |
| Tag | `st` `0x02` | Funding-tree output |
| Tag | `st` `0x03` | Hold output, its one field |
| Tag | `st` `0x04` | Reserved; not assigned in this version |
| Record magic | `stb` `0x01` | Bucket record, version 1 |
| Record magic | `ste` `0x01` | Object entry, version 1 |
| Record magic | `stp` `0x01` | Piece, version 1 |
| Record magic | `sto` `0x01` | Outcome record, version 1 |
| Record magic | `stf` `0x01` | Front statement, version 1 |
| Record magic | `stq` `0x01` | Challenge request, version 1 |
| Record magic | `str` `0x01` | Challenge response body, version 1 |
| Topics | `tm_bstore_<name>_<suffix>` | A bucket's records topic, which overlay hosts carry; `<name>` is 1 to 25 characters and `<suffix>` is 10 random lowercase letters chosen when the bucket is created |
| Topics | `tm_bstoreblob_<name>_<suffix>` | The same bucket's blob topic, which storage providers subscribe to and no host admits; the same `<name>` and `<suffix>` |
| Lookup service | `ls_bstore` | Lookup service for every bucket on a host |
| Host route | `<base>/ls_bstore/terms` | The host terms document for priced questions |
| Provider routes | `<front>/challenge`, `<front>/renew`, `<front>/settle`, `<front>/terms` | A storage provider's routes; a derived front ends `/bstore/v1` |
| Baskets | `bstore fund`, `bstore entry funding`, `bstore piece funding`, `bstore outcome funding`, `bstore front funding`, `bstore chain funding`, `bstore chain`, `bstore hold`, `bstore kill tombstone` | Wallet baskets |
| Domain string | `bstore bucket id v1` | Hashed into a bucket id |

The prefix `st` is registered to bstore. `0x62`, `0x65`, `0x66`, `0x6f`,
`0x70`, `0x71` and `0x72` are never assigned as tag type bytes under it,
because `st` followed by one of them is the first three bytes of the record
magics `stb`, `ste`, `stf`, `sto`, `stp`, `stq` and `str`. `0x00` is not
assigned. `0x04` is reserved and not assigned.

bstore owns both the `tm_bstore_` and the `tm_bstoreblob_` topic
namespaces: no other application names a topic that starts with either.
Neither namespace is a prefix of another registered one, and a bucket's
topics carry entropy under the rule above, because anyone can create a
bucket. With `tm_bstoreblob_`, the separating underscore and the suffix
taking 25 characters, `<name>` has at most 25, and the records topic takes
the same bound so that one name serves both.

bstore registers no certificate type: which providers a writer treats as
independent operators is the writer's own policy.

Borrowed, not registered: bstore reads and writes BRC-26 advertisements
under `[2, "uhrp advertisement"]` with key id `1`, as the SDK has it, and
pays providers by BRC-29 under `[2, "3241645161d8"]`, each as its
specification defines it. Its pieces are CHIRP (BRC-167) profile 1 objects,
whose roots carry no extension.
bstore-bridge asks `ls_uhrp`, the upstream UHRP lookup service, at an
overlay host that serves it; the name is upstream's.

### bweb

A web origin on overlay hosts: a site as a chain of mined tokens over a
bstore bucket, with hosting offers, servers' advertisements, their terms and
outcome records on carriers.
**Provisional** (the specification is a draft; nothing is frozen).

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "bweb origin"]` | Every bweb derivation (counterparty anyone) and a host's fund key |
| Key ids | `site`, `site-chain`, `terms`, `hosting`, `serve`, `outcome`, `fund` | The site token, the tree that pays for a chain's first token, a server's terms, a hosting offer, a serving advertisement, an outcome record, the fund key |
| Tags | `bw` `0x01` to `0x05` | Site token, funding-tree output, hosting output, serving advertisement, terms |
| Record magic | `bws` `0x01`, `bws` `0x02`, `bwt` `0x01`, `bwa` `0x01`, `bwo` `0x01` | Site record (version 2: names as hashes, redirect rules), terms, advertisement, outcome |
| Topics | `tm_bweb_<id>` | One site's topic; `<id>` is the first 56 lowercase hex digits of the site id |
| Lookup service | `ls_bweb` | Lookup service for every site on a host |
| Basket | `bweb fund` | A host's wallet basket |
| Domain strings | `bweb site id v1`, `bweb terms v1`, `bweb abuse report v1`, `bweb abuse action v1`, `bweb site name v1` | Hashed into a site id and into a race's commitment; signed in an abuse report and in a desk's action; `bweb site name v1` hashed with the site id and a host name into the name hashes of a version 2 site record |
| Permission service label | `bweb` | `bweb/write/<site id>`: publish to the site (borg policy) |

The prefix `bw` is registered to bweb. `0x61`, `0x6f`, `0x73` and `0x74` are
never assigned as tag type bytes under it, because `bw` followed by one of
them is the first three bytes of the record magics `bwa`, `bwo`, `bws` and
`bwt`. `0x00` is not assigned.

bweb owns the `tm_bweb_` topic namespace. **A recorded departure from the
topic rule:** a site's topic is 64 characters and carries hex digits, where
BRC-87 allows letters and 50. The owner ruled it on 2026-11-27: one topic
per site, named by 224 bits of the site id, at the longest name the plane's
object format carries. A host that enforces BRC-87's form refuses these
names; overlay-engine does not.

Borrowed, not registered: bweb reads bstore's records and runs its race
under bstore's identifiers, and pays servers by BRC-29 under
`[2, "3241645161d8"]`.

### bdns

A DNS zone on overlay hosts: a record set and an origin as chains of mined
tokens, with attached and host records and leaves pieces on carriers.
**Provisional** (the specification is a draft; it freezes when the first
token is minted on a chain that is kept).

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "bdns records"]` | A record set's derivations (counterparty anyone) |
| Protocol | `[1, "bdns origin"]` | An origin's derivations (counterparty anyone) |
| Protocol | `[1, "bdns member"]` | Attached and host records |
| Protocol | `[1, "bdns fund"]`, key id `fund` | The embedded wallet's funding key |
| Protocol | `[2, "bdns publisher"]` | The wallet HMAC (counterparty self) a home's publisher key is made from |
| Key ids | `state`, `chain`, `attach`, `host`, `guard` | The token's lock and field signature; the tree that pays for a chain's first token; an attached record; a host record; a guard's field signature |
| Tags | `bd` `0x01` to `0x03` | Record set token, funding-tree output, origin token |
| Tags | `bd` `0x04`, `bd` `0x05` | Retired (version 1's attached and host records); refused, never reassigned |
| Record magic | `bdr` `0x01`, `bdo` `0x01`, `bda` `0x01`, `bdh` `0x01`, `bdl` `0x01` | Record set, origin, attached record, host record, leaves piece |
| Topics | `tm_bdns_<id>` | One chain's topic; `<id>` is the first 16 bytes of the chain's identifier written as 28 lowercase letters |
| Lookup service | `ls_bdns` | Lookup service for every chain on a host |
| Basket | `bdns fund` | Wallet basket |
| Domain strings | `bdns record set id v1`, `bdns origin id v1`, `bdns origin commitment v1`, `bdns publisher key v1`, `bdns guard possession v1 ` (with its trailing space) | Hashed into the identifiers and the commitment; the data of the wallet HMAC a publisher key is made from, so that no chain carries the identity key; signed to show possession of a guard key |
| Permission service label | `bdns` | `bdns/write/<domain>/<name>`: serve behind a name (borg policy) |

The prefix `bd` is registered to bdns. `0x61`, `0x68`, `0x6c`, `0x6f` and
`0x72` are never assigned as tag type bytes under it, because `bd` followed
by one of them is the first three bytes of the record magics `bda`, `bdh`,
`bdl`, `bdo` and `bdr`. `0x00` is not assigned.

bdns owns the `tm_bdns_` topic namespace.

### beefcat

A file through unmined carriers on the plane. Not a member of the family;
registered so that nothing else takes its names. **Frozen** (beefcat
`docs/frozen.md`).

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "beefcat carrier"]` | The carrier's lock (key id `1`) and the fund key (key id `fund`) |
| Funding tag | `beefcat fund` | A funding-tree output's tag: the whole string, not a two-byte prefix |
| Chunk magic | `BCAT`, version `1` | The header of a chunk inside a carrier: four letters, outside the record-magic rule because it is not a committed record |
| Basket | `beefcat fund` | Wallet basket |

beefcat names no topic of its own: a sender and a receiver agree on one.

### topic interest

Internet Postage in its standing use: one stamp buys one topic at one door
(an interest relay or a delivery edge) for one period (BRC-223 wire version
1, the proof extension). The profile is `postage.InterestProfile` in this
library. **Provisional** until its first mint (not yet committed on chain;
assigned here).

| Kind | Value | Use |
|---|---|---|
| Protocol | `[2, "topic interest"]` | The record and the stamp |
| Key id | `record` | The record output and its field signature (counterparty anyone, so anyone checks it from the identity) |
| Key ids | `<32 lowercase hex digits>`: the sheet's key id, 16 random bytes chosen per sheet | A stamp's lock, counterparty the door, so only the door recognizes it |
| Tag | `ti` `0x02` | A stamp output (the funding-tree output of the family's rule) |
| Record magic | `tir` `0x01` | The carrier's payload, version 1: 122 bytes, the magic then topic (32), identity (33), door (33), sheet key id (16), NotAfter (4, big-endian) |

The prefix `ti` is registered to topic interest. `0x72`, `0x6f` and `0x68` are never assigned as tag type bytes under it, because `ti` `0x72`, `ti` `0x6f` and `ti` `0x68` are the starts of the record magics `tir`, `tio` and `tih`.

Provable topics are topic interest's own. Their ownership record is checked
by `postage.ProveTopic`, never by `Check`: it pays for nothing.
**Provisional** until its first use.

| Kind | Value | Use |
|---|---|---|
| Topics | `tm_pt_<sheet txid>_<n>`: the txid of a sheet of topic interest stamps in lowercase hex as displayed, and `n` in decimal (0 to 4294967295, no leading zero) | A topic whose owner is proven from headers; its entropy is the sheet's txid |
| Key id | `owner` | The ownership record and its field signature, under `[2, "topic interest"]`, counterparty anyone |
| Record magic | `tio` `0x01` | The ownership payload, version 1: 73 bytes, the magic then the sheet's txid as hashed (32), `n` (4, big-endian), the owner's identity (33). It names the sheet the carrier's stamp is on |

Host stamps are topic interest's own too: a host's evidence that it tied
coin to a topic it wants (1bsv-ops `docs/design/service/host-stamps.md`).
The stamp is made out to no door, so any hop checks it, with a `Verifier`
whose `Policy.To` is nil; it buys nothing. **Provisional** until its first
use.

| Kind | Value | Use |
|---|---|---|
| Key ids | `<32 lowercase hex digits>`: the sheet's key id; `host` | The stamp's lock, counterparty anyone, so any hop recomputes it from the identity; the record and its field signature, counterparty anyone |
| Tag | `ti` `0x02` | The stamp output, as a topic interest stamp; its key tells the two apart |
| Record magic | `tih` `0x01` | The host payload, version 1: 89 bytes, the magic then topic (32), identity (33), sheet key id (16), NotAfter (4, big-endian) |

### certified address

An IPv6 address only one key can claim (package `bca`): its interface
identifier is a hash over a registration of the key, mined in a block. The
registration is a profile of its own, so any mined transaction of the
registrant's may carry it, and it sits under a key of its own, so one
registration outlives the sheets of stamps that pay for a station's
traffic; spending it withdraws the address. **Provisional** until its
first registration on the real chain.

| Kind | Value | Use |
|---|---|---|
| Protocol | `[1, "certified address"]` | The registration key |
| Key id | `registration` | The registration output's lock and its field signature (counterparty anyone, so anyone recomputes the key from the identity) |
| Tag | `ca` `0x01` | The registration output: the tag, SHA-256 of the identity key (32), the modifier root (32), the /64 prefix (8), then the signature |
| Record magic | `cac` `0x02` | The certificate's encoding, version 2 (not on chain: what a registrant hands a checker). Version 1 (`0x01`, v0.67.0 only) carried no acceptance and is refused |
| Signed message | `caa` `0x01` | Starts the message of an acceptance: the registration key's signature over its registration's outpoint, carried in the certificate (not on chain) |

The prefix `ca` is registered to certified addresses. `0x63` and `0x61` are never
assigned as tag type bytes under it, because `ca` `0x63` is the start of
the record magic `cac` and `ca` `0x61` of the acceptance message `caa`.

### overlay-engine

Not an application. Its `anytx` module answers `ls_anytx` (by outpoint, from
the engine's storage) on whatever topics a host mounts it on; the name is
recorded here so that no application takes it.

## Replay-only topic families

A topic family whose application is a chain of tokens is caught up by the
application's own ordered replay, never by an unordered synchronization of
unspent outputs: one carries only unspent outputs, so it never carries a
chain's spent tokens, and it drops what a topic manager refuses without
retrying it. The families are one table, `module.ReplayOnly` in the Go
package `module`, which every host reads; the rows below are that table. The
rule follows the topic name, whichever module manages the topic.

| Topics | Application | Rule |
|---|---|---|
| `tm_bsecret_` | bsecret | bsecret `docs/spec.md` section 11.6 |
| `tm_bstore_` | bstore | bstore `docs/spec.md` section 12.6 |
| `tm_bstoreblob_` | bstore | bstore `docs/spec.md` section 12.6 |
| `tm_borg_` | borg | borg `docs/spec.md` section 11.6 |
| `tm_bchat_` | bchat | **Reserved.** The family is a chain joined by replay; a host that carries such a topic never synchronizes it unordered |
| `tm_bweb_` | bweb | bweb `docs/spec.md` section 8 |
| `tm_bdns_` | bdns | bdns `docs/spec.md` section 12 |

A topic belongs to a family when its name starts with the family's prefix,
trailing underscore included. An application whose specification forbids an
unordered synchronization registers its family here in the same change that
adds its row to the table, and a row is never removed: a host built on an
earlier table would go on synchronizing the family unordered. A family
not listed (`tm_finger`, `tm_log_`, `tm_bbox_`) may be synchronized unordered.

## Not registered

Every bcommon package that derives, tags or names takes the value from its
caller; the library's own entries are those under [bcommon](#bcommon). Its
test vectors use `[1, "vector sample"]` and the prefix `vx` (`vx` `0x01`,
`vx` `0x02`); both are reserved for tests and no application may use them.

## Outside registries

Numbers an outside authority assigned, recorded here so that every
repository reads one place.

| Registry | Number | Holder | Use |
|---|---|---|---|
| IANA private enterprise numbers (`1.3.6.1.4.1`) | 68229 | Lightweb Inc. | vendor-specific fields in existing protocols; nothing uses it yet |
