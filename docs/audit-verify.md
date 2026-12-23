# Verify an audit range offline

> **Note:** The standalone `busbar-audit-verify` CLI binary has been retired from the Busbar Engine
> distribution and is no longer built from `busbar-kernel-audit`. Managed and offline audit
> verification is provided through **Busbar Console**. The published digest and verification
> contracts below ([v7](audit-chain-digest-v7.md), [link-v1](audit-link-v1.md), and
> [billing-link-v1](audit-billing-link-v1.md)) remain the authoritative specification for verifying
> captured `/api/v1/admin/audit/*` responses with SHA-256 and strict Ed25519 verification.

The retired `busbar-audit-verify` CLI interface (superseded by Busbar Console verification)
documented below specifies the offline verification rules for captured audit API responses without
starting the busbar server, loading plugins, contacting a node, or reading any signing secret. It
uses the published [v7](audit-chain-digest-v7.md), [link-v1](audit-link-v1.md) and
[billing-link-v1](audit-billing-link-v1.md) digest contracts, SHA-256 and strict Ed25519
verification. The older recipe pages ([v2](audit-chain-digest-v2.md), [v4](audit-chain-digest-v4.md),
[v5](audit-chain-digest-v5.md), [v6](audit-chain-digest-v6.md)) describe what 1.6.0 development
builds sealed; no release wrote them (1.5.5 named no recipe), and a compliant verifier refuses a
record naming one as an unknown recipe.
Linked windows support page stamps signed by the Bootstrap key, `live` and `final` pages signed by
a per-boot notary key the Bootstrap key certified, break notices, and the node's seal row.

```sh
busbar-audit-verify --keys trusted-keys.json --range range.json
busbar-audit-verify --keys trusted-keys.json --range range.json --trusted-head retained-head.json
```

Inputs are ordinary JSON files containing the unmodified bodies from these reads:

| Option | Body | Trust requirement |
| --- | --- | --- |
| `--keys` | `/api/v1/admin/audit/keys` | The response, unmodified: the keys are under `items`. A page whose `next_cursor` is not null is one page of several and is refused as an incomplete key set. Authenticate these public keys independently, using your deployment's established trusted channel or previously recorded keys. |
| `--range` | `/api/v1/admin/audit/range?from=START&to=END` | Untrusted evidence to verify. Request the exact inclusive window you intend to check. |
| `--trusted-head` | `/api/v1/admin/audit/head` | An independently retained terminal head whose origin and custody you trust. Its sequence must equal `END`. |

For a linked window, `--keys` must contain exactly one key that you have independently
established is the **deployment Bootstrap key authorized for the node being checked**.
Authenticating a public key alone does not establish that role. An authentic delegated key,
an arbitrary one-row `/keys` response, or a stamp declaring `key_cert:0` is insufficient.
This key-to-deployment/node authorization is your trust premise; the tool cannot derive it
from the untrusted range. Legacy individually signed windows continue to accept multiple
independently trusted keys.

The tool cannot establish the provenance of a file you mark trusted. Downloading keys and a head
alongside a range from an untrusted party supplies no independent trust. The range's own `anchor`
is never treated as an external anchor. For legacy windows, if its record is included, all five head fields are checked
against that record. For a source anchor before the window, only its digest signature can be
checked: its sequence and clock are not independently authenticated by that signature.
For linked windows, a non-null anchor must exactly equal one supplied page stamp. A stamp's
optional `seq`, `hash`, and `wall` aliases must agree with its signed `to`, `fingerprint`,
and `stamped_ms / 1000` fields. The same check applies to a separately trusted stamp head.

Exit status **0** means the checks completed without invalid evidence. A linked window can still
be partially or wholly unauthenticated: inspect the result and coverage fields. Standard output
is one JSON object containing the inclusive `from` and `to`, record count, `starts_at_genesis`,
and one of these results:

- `signed-consistent-window`: for legacy windows, every requested record has a valid signature
  under the supplied trusted keys. For linked windows, at least one requested record is
  authenticated, either by its legacy signature or by a checked Bootstrap page and the digest/link
  walk through that page's endpoint. Check `all_requested_records_authenticated`,
  `authenticated_records`, `breaks`, `unauthenticated_tail`, and `unchecked_stamps` before treating
  a linked window as fully authenticated. All returned and covering records must match their
  digests and have consecutive positions and links.
  This says nothing about omitted records outside the window. Rewriting the unsigned range bounds
  can disguise a truncated chain as a shorter window.
- `complete-through-trusted-head`: every requested record is authenticated and the independently
  retained terminal head matches. Legacy heads match position, hash, signature, key identifier and
  wall clock. Linked heads match every signed page field and each supplied alias; no requested
  position may be in a break, and no stamp may remain endpoint-unchecked.
  Completeness applies **only from the reported start through that head**. A window starting after
  genesis proves nothing about earlier retained records; the first predecessor is taken as given.
- `null`: the linked digest/link walk is consistent but no requested record is authenticated.
  A valid break signature does not authenticate any record. An endpoint outside the downloaded
  records and cover is counted in `unchecked_stamps` and grants no coverage.

Linked reports set `authority_mode` to `caller-trusted-deployment-bootstrap-for-node` and
`delegated_authority_supported` to true, and report `certified_pages` (pages a certified notary
key signed) and `seal_row` (the seal row's outcome, or null). A page authenticates only the suffix actually walked
through its endpoint, never an unwalked prefix. `pages`, `final_pages`, and `restart_sealed` count
checked pages intersecting the requested window. A signed break explains an unsealed interval;
it does not repair missing authentication. Empty signed break intervals report an observation
without assigning any line. Overlapping pages, page/break overlap, and gaps between pages without
signed break evidence are refused. Supplying `--trusted-head` with incomplete evidence fails.

Every report sets `freshness_verified` and `source_anchor_is_external_trust` to false. An old trusted
head proves an old prefix, not that it is the current tip. A signature proves possession of the
signing key, not an honest clock or absence of events that were never recorded. A key holder can
rewrite and re-sign a chain; an independently preserved head detects rewrites affecting its prefix.

What the record cannot prove on its own. Offline verification takes exactly three inputs: the
trusted keys, one range, and optionally one retained head (`--keys`, `--range`, `--trusted-head`).
It reads no store, no node list and no clock. Two cuts therefore pass without a retained head: a
chain cut back to an earlier signed stamp (the shorter window reports `signed-consistent-window`),
and a chain removed altogether (the verifier is never shown it). Each is detected only against
evidence you keep outside the record: a retained head or stamp (`--trusted-head`) for the first,
and your own list of the nodes that should have a chain for the second. Every report says so by
carrying `freshness_verified: false`.

Exit status **1** means an input or verification failed; the reason is written to standard error.
A short API response is reported as an incomplete requested fetch, not automatically as tampering.
The API allows short responses, but this tool requires the exact requested window. It refuses an
empty requested window because there is no signed record to verify. Fetch the retained window up
to the independently recorded head before using completeness mode.

Unknown recipe versions, signature domains and algorithms are refused. The verifier checks both
`busbar.audit.link.v1` and [`busbar.audit.billing_link.v1`](audit-billing-link-v1.md) records inside a linked
envelope. A checked signed page authenticates the records it covers. The envelope itself uses
`recipe:"busbar.audit.link.v1"`, `signature_domain:"busbar.audit.stamp.v1"`, and the established
signature algorithm. Its `records` contain the exact requested window; `cover` contains a
consecutive authentication suffix immediately afterward; `stamps` contains complete signed pages
and break notices (`kind:"break"`). Page and break integers are JSON integers; record integers
remain canonical decimal strings. Missing or rewritten signed fields fail verification.
Which key may sign which page is checked in journal order (each stamp, break notice and
certificate carries the WAL `node_seq` it was read at). An `after_restart` page and every break
notice verify under the Bootstrap key with `key_cert:0`. A `live` or `final` page verifies under the
Bootstrap key with `key_cert:0`, or under the notary key certified by the `notary_delegation` line whose
WAL position its `key_cert` names. That line must be in `certs` or among the walked lines, carry a
valid Bootstrap signature over its node, chain position, predecessor and key, sit at or before the
page's `to`, precede the page in the journal, and still be current: a later valid certificate, or
a valid `final` or `after_restart` page between them, ends the key. Otherwise the result is
"stamp key not certified". A certificate line among the walked lines is digested by its own
record recipe and linked like any line. Supersession outside the downloaded evidence cannot be
seen; verify the whole retained chain to apply the key map completely. A non-null `seal_row` must
decode; a `stamp` outcome must be an `after_restart` page naming the row's sealer and is checked
like a journal page, a `break` outcome like a break notice, and `clean` authenticates nothing.
Every record names its own recipe. Recipe numbers must be canonical decimal strings, preserving full u64
precision; group counts must match array lengths. A linked fingerprint includes the optional v7
records tail when present. Unsigned linked records cannot pass authentication without a checked page.
A line with its own `recipe:"busbar.audit.billing_link.v1"` (journal tag `audit.billing_line.v1`, the line a unit seals
when it carries selected billing evidence) travels in the same link.v1 envelope, has no per-line
signature, and is authenticated only by a checked page and the walk through its endpoint, like a
link.v1 line. Its fingerprint is recomputed from the billing-link-v1 page's field table: the framed
`link_recipe`, the mandatory records fields, every billing partition and class row, then the
optional delivery tail and the link. Before that, the line must meet the page's billing grammar
and bounds (presence flags, frozen spellings, canonical nonnegative counts, ordinals, class order
and names, the 256-attempt, 64-class, 4096-byte identity and 4 MiB extension bounds); any breach
refuses the whole range. A billing_link.v1 line in a legacy envelope, and an envelope that names
`busbar.audit.billing_link.v1`, are refused.
Only the fields defined by the published recipe are digested; unrelated JSON additions are not
authenticated by an audit signature.

The standalone `busbar-audit-verify` binary has been retired and is no longer built from
`busbar-kernel-audit`. Verify captured `/api/v1/admin/audit/*` responses through **Busbar Console**
or an independent verifier implementing the published SHA-256 and Ed25519 contracts linked above;
no running busbar server or signing secret is needed for offline verification.
