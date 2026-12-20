# Bindings: one text form for every service under a name

A binding says which unit of a service answers under a domain name: this
name is that bweb site, this origin has that key, this domain's lookup
service is served there. Every service binds in the same form, so one
reader reads them all and a zone's guard protects them all. Package
`binding` (Go only) parses and writes the form and holds the registry
below.

## 1. The form

| Rule | |
| --- | --- |
| Where | a text record at `_<label>.<name>` in a zone's record set. No new record kind |
| Text | `v=<label><version>` first, then the label's fields as `field=value` pairs in the registry's order, one space between. One DNS character string, at most 255 bytes |
| Values | printable ASCII. A space, a control character, a byte above 0x7e, `"`, `\`, `%` and `;` are written as `%XX` in upper-case hexadecimal, and nothing else is: one value has one spelling. A free-text value (`_trust` `name`, `note`), unescaped, is valid UTF-8 with no control (Cc), format (Cf) or bidirectional control character |
| Optional fields | left out entirely; the others keep their order |
| Target | a unit by its identifier, or a name. Never an address, never a provider |
| Protection | every registered label is a protected name: a change of any binding needs the zone guard's second key (bdns `docs/spec.md` section 5.1) |

`binding.Parse` refuses a text that is not exactly this: an unregistered
label or version, a field out of order, repeated, unknown or missing, a
value that breaks its rule, and any other spelling of an escape.
`binding.Format` writes the one text, and whatever `Parse` accepts
`Format` writes back byte for byte.

A binding is one fact for a name and a service. It grows with the names a
publisher uses, never with providers, servers or traffic. There is no
wildcard binding: a rule binding every name below a point would hide which
unit answers a name from anyone reading the zone.

## 2. The registry

A label keeps its row once an application has published a binding of it on
a chain that is kept. A change of fields is a new version: a new row, never
an edit. A label is 1 to 15 lower-case letters, no digit, so the version
after it reads one way. Registering one is a change to this table and to `binding.go` in one
pull request, checked against every row.

| Label | Version | Fields, in order | Renders to | Owner |
| --- | --- | --- | --- | --- |
| `_bdns` | 1 | `zone`: the origin's 28 lower-case letters; `key`: its genesis key, 66 lower-case hexadecimal digits | DNS text: an origin's control proof | bdns `docs/spec.md` section 11 |
| `_bweb` | 1 | `site`: the site id, 64 lower-case hexadecimal digits | DNS text: the site a name serves | bdns `docs/spec.md` section 11, bweb `docs/spec.md` |
| `_overlay` | 1 | `service`: a BRC-22 topic manager or BRC-24 lookup service name, `tm_` or `ls_` then BRC-87 letters and single underscores, at most 50; `url`: the `https` base URL that serves it, at most 200 bytes, no query or fragment | `/manifest.json`: `metanet.overlays[service] = url` (BRC-180). One record for each service at the same name | this file |
| `_trust` | 1 | `key`: a compressed secp256k1 key, 66 lower-case hexadecimal digits; `name`: 5 to 30 characters; `note`: 5 to 50 characters; `icon` (optional): an `https` image URL, at most 200 bytes | `/manifest.json`: `metanet.trust` (BRC-68). Written only where the owner chooses to show a key: a publisher is a pseudonym until it says otherwise | this file |

The other b-apps (bstore, bfinger, bbox) add a row when they need a
binding; this file fixes the form only.

## 3. The manifest is written from bindings

`/manifest.json` at a domain's root is where BRC-68, BRC-169 and BRC-180
clients look. The publisher's tool writes its `metanet` object from the
`_overlay` and `_trust` bindings at the name and stores the file as an
ordinary object of the site bound there, so it is proven like any other
object. No server makes it up at request time.

## 4. Checks across services

A binding points from one chain to another. A check that reads both (the
site exists, its record commits to this name, the manifest object matches)
never decides admission: it runs in the publisher's plan before it signs
and in a prober afterwards.
