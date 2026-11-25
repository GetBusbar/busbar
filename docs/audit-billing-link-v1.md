# Complete selected-attempt audit links

`busbar.audit.billing_link.v1` is `Recipe::V9`, persisted as `audit.billing_line.v1`. One line retains
one logical unit's complete ordered session/preparation history. The four diagnostic
attempt slots remain separate. V9 carries no per-line signature: authenticated page
coverage must bind its exact canonical fingerprint and original journal identity.
The presence of a line or an unverified stamp is not proof of coverage.

A V9 line is published by the range read inside the ordinary link envelope
(`recipe:"busbar.audit.link.v1"`, `signature_domain:"busbar.audit.stamp.v1"`), with its own
`recipe:"busbar.audit.billing_link.v1"`, `signature:null` and `key_id:null`. It is vouched for exactly as a
link.v1 line is: by a page stamp (`audit.stamp.v1`) over the fingerprint of the page's last line,
and the digest-and-link walk from the line to that endpoint. The page stamp, the break notice and
the `notary_delegation` certificate line are those of [audit-link-v1.md](audit-link-v1.md), unchanged.
The offline verifier, `busbar-audit-verify` ([audit-verify.md](audit-verify.md)), embeds this page
and reads its field table to recompute a V9 fingerprint.

These names are new in 1.6.0 (FORMATS-PUBLISHED-NAMES): no earlier build wrote them. A 1.6.0
development build wrote this line as `busbar.audit.link.v2` (journal tag `audit.v9`, `/records`
schema `busbar.unit_record.v2`); 1.6.0 refuses such a store at boot and reads none of those names.

## Canonical hash

Use SHA-256. Frame every field as its byte length (u64 big endian) followed by
its bytes. Text is UTF-8; numeric field bytes are u64 big endian; the predecessor
is 32 raw bytes, with zero bytes at genesis. Do not insert an intermediate content
digest. The range read publishes every field as a JSON string under the name in the
table below (numbers as canonical decimal text); the `kind` column alone says how a
field is framed. The exact sequence is:

1. `link_recipe` text, literal `busbar.audit.billing_link.v1`.
2. Existing V8 content from `subject_tag` through `attempts_total`, in
   `recipe::visit_content` order. `lines_count` must be zero.
3. Mandatory `user_present` number, `user` text, `labels_count` number, then
   ordered `labels[].name` and `labels[].value` texts. Absent user is `0,""`;
   empty labels still carry their zero count.
4. The billing fields below, as emitted by `PartitionedBillingV1::visit`.
5. The optional delivery tail of link.v1, framed exactly when the line carries
   `delivery_state`.
6. The optional minted-via tail, then the optional delegate tail, in the same
   order and framing as link.v1.
7. Existing trailer: `linked_ms`, `seq`, raw `prev_hash`.

A field named `group[].member` repeats once per element of the published array `group`, framed
element by element, in order; the element count is the field `group_count` before it, and a
verifier refuses a count that differs from the array's length. The field table, in position order:

| Position | Field | Kind |
| --- | --- | --- |
| 1 | `link_recipe` | text |
| 2 | `subject_tag` | text |
| 3 | `subject_value` | text |
| 4 | `unit_key` | number |
| 5 | `incarnation` | number |
| 6 | `op_class` | text |
| 7 | `destination` | text |
| 8 | `parent` | number |
| 9 | `pre_hook_head` | text |
| 10 | `post_hook_head` | text |
| 11 | `wall` | number |
| 12 | `mono` | number |
| 13 | `node` | number |
| 14 | `origin_kind` | text |
| 15 | `outcome` | text |
| 16 | `step` | text |
| 17 | `finish` | text |
| 18 | `hook_failed` | number |
| 19 | `emission_delta` | text |
| 20 | `stale_policy` | number |
| 21 | `lines_count` | number |
| 22 | `lines[].class` | text |
| 23 | `lines[].quantity` | text |
| 24 | `lines[].source` | text |
| 25 | `lines[].estimated` | number |
| 26 | `tier_bp` | number |
| 27 | `fee_count` | number |
| 28 | `rate_card_key_present` | number |
| 29 | `rate_card_version` | text |
| 30 | `bucket_chain_ref` | text |
| 31 | `hold_ref` | text |
| 32 | `settle_ref` | text |
| 33 | `slice_ref` | text |
| 34 | `lease_ref` | text |
| 35 | `lease_epoch` | number |
| 36 | `policy_epoch` | number |
| 37 | `hooks_count` | number |
| 38 | `hooks[].hook` | text |
| 39 | `hooks[].head` | text |
| 40 | `hooks[].failed` | number |
| 41 | `replayed` | number |
| 42 | `children_count` | number |
| 43 | `children[]` | number |
| 44 | `correlation_hash` | text |
| 45 | `wall_ms` | number |
| 46 | `attribution` | text |
| 47 | `boot_nonce` | text |
| 48 | `status` | number |
| 49 | `ttft_us` | number |
| 50 | `total_us` | number |
| 51 | `attempts_count` | number |
| 52 | `attempts[].outcome` | text |
| 53 | `attempts[].target` | text |
| 54 | `attempts[].reason` | text |
| 55 | `attempts[].us` | number |
| 56 | `attempts_total` | number |
| 57 | `user_present` | number |
| 58 | `user` | text |
| 59 | `labels_count` | number |
| 60 | `labels[].name` | text |
| 61 | `labels[].value` | text |
| 62 | `billing_version` | number |
| 63 | `billing_revision` | number |
| 64 | `billing_request_set` | text |
| 65 | `billing_routing_generation` | number |
| 66 | `billing_era_at` | number |
| 67 | `billing_era_entry_present` | number |
| 68 | `billing_era_entry` | text |
| 69 | `billing_session_instance` | text |
| 70 | `billing_session_lane` | text |
| 71 | `billing_session_provider_present` | number |
| 72 | `billing_session_provider` | text |
| 73 | `billing_metered` | number |
| 74 | `billing_logical_request` | text |
| 75 | `billing_logical_preparation` | number |
| 76 | `billing_fee_state` | text |
| 77 | `billing_fee_lane_present` | number |
| 78 | `billing_fee_lane` | text |
| 79 | `billing_fee_era_at` | number |
| 80 | `billing_fee_era_entry_present` | number |
| 81 | `billing_fee_era_entry` | text |
| 82 | `billing_disposition` | text |
| 83 | `billing_reason` | text |
| 84 | `billing_far_end_answered` | number |
| 85 | `billing_caller_bytes_committed` | number |
| 86 | `billing_final_target_present` | number |
| 87 | `billing_final_target` | number |
| 88 | `billing_partitions_count` | number |
| 89 | `billing_partitions[].scope` | text |
| 90 | `billing_partitions[].preparation` | number |
| 91 | `billing_partitions[].dispatch_present` | number |
| 92 | `billing_partitions[].dispatch` | number |
| 93 | `billing_partitions[].kind` | text |
| 94 | `billing_partitions[].instance` | text |
| 95 | `billing_partitions[].lane` | text |
| 96 | `billing_partitions[].provider_present` | number |
| 97 | `billing_partitions[].provider` | text |
| 98 | `billing_partitions[].selected_set_present` | number |
| 99 | `billing_partitions[].selected_set` | text |
| 100 | `billing_partitions[].resource_present` | number |
| 101 | `billing_partitions[].resource` | text |
| 102 | `billing_partitions[].transport` | text |
| 103 | `billing_partitions[].finality` | text |
| 104 | `billing_partitions[].classes_count` | number |
| 105 | `billing_classes_count` | number |
| 106 | `billing_classes[].partition` | number |
| 107 | `billing_classes[].class` | text |
| 108 | `billing_classes[].reported_present` | number |
| 109 | `billing_classes[].reported_count` | text |
| 110 | `billing_classes[].floor_present` | number |
| 111 | `billing_classes[].floor_count` | text |
| 112 | `billing_classes[].estimated_present` | number |
| 113 | `billing_classes[].estimated_count` | text |
| 114 | `billing_classes[].selected_present` | number |
| 115 | `billing_classes[].selected_count` | text |
| 116 | `billing_classes[].selected_source` | text |
| 117 | `billing_classes[].billed_present` | number |
| 118 | `billing_classes[].billed_count` | text |
| 119 | `billing_classes[].billed_source` | text |
| 120 | `billing_classes[].rate_high_water` | text |

The delivery tail follows the billing fields only when the line seals how the unit's answer
reached its caller:

| Position | Field | Kind | Present |
| --- | --- | --- | --- |
| 121 | `delivery_state` | text | delivery tail |
| 122 | `delivery_reason` | text | delivery tail |
| 123 | `delivery_body_bytes` | number | delivery tail |

### The minted-via tail

When the unit was admitted on an issuer-minted credential, the minted-via tail follows any
delivery tail. Frame both fields exactly when the published line carries `minted_via_issuer`;
a line without it keeps its original digest.

| Position | Field | Kind | Present |
| --- | --- | --- | --- |
| 124 | `minted_via_issuer` | text | minted-via tail |
| 125 | `minted_via_client` | text | minted-via tail |

### The delegate tail

Positions 126 to 135 follow the line's other content, after any minted-via tail, ONLY when
the unit was admitted on a delegated `bbd_` token (A2 v2 section 9). A line without it has no
delegate tail and keeps its digest byte for byte; a verifier frames the tail exactly when the
published line carries `delegate`, whose value is always the text `delegate`. The subject stays
the root key id; the tail names the token with no key row to resolve: `delegate_id` is the
token id, `delegate_chain` its ancestor token ids outermost first (at most 2), `delegate_exp`
its expiry in Unix seconds, `delegate_audience` its audience (empty, with
`delegate_audience_present` `0`, when unbound), `delegate_ceiling` its own spend ceiling in
micros (`0`, with `delegate_ceiling_present` `0`, when it has none) and
`delegate_scope_digest` the SHA-256, as 64 lowercase hex characters, of the token's canonical
scopes: the same digest the token's `credential.delegate` mint row carries as `sc_digest`.

| Position | Field | Kind | Present |
| --- | --- | --- | --- |
| 126 | `delegate` | text | delegate tail |
| 127 | `delegate_id` | text | delegate tail |
| 128 | `delegate_chain_count` | number | delegate tail |
| 129 | `delegate_chain[]` | text | delegate tail |
| 130 | `delegate_exp` | number | delegate tail |
| 131 | `delegate_audience_present` | number | delegate tail |
| 132 | `delegate_audience` | text | delegate tail |
| 133 | `delegate_ceiling_present` | number | delegate tail |
| 134 | `delegate_ceiling` | number | delegate tail |
| 135 | `delegate_scope_digest` | text | delegate tail |

The link, absorbed last:

| Position | Field | Kind |
| --- | --- | --- |
| 136 | `linked_ms` | number |
| 137 | `seq` | number |
| 138 | `prev_hash` | bytes32 |

Positions 2 to 56 and 121 to 138 hold what the same fields hold in
[audit-link-v1.md](audit-link-v1.md) ("What the fields hold"); `rate_card_key_present` and
`rate_card_version` keep its spelling rules.

## What the billing fields hold

The billing extension's ordered `billing_partitions[]` rows are the session partition, when there
is one, then every preparation in ordinal order. Its `billing_classes[]` rows follow all
partitions: each partition's classes in ascending class-name order, partition by partition.

`partition` is the zero-based partition index. All presence/boolean fields are
exactly 0 or 1. An absent text/count has an explicit empty text; an absent selected
or billed quantity also has empty source text. Counts are canonical nonnegative
exact decimals, including known zero. Sources are `reported`, `floor`, `estimated`;
a selected or billed quantity equals the slot its source names, and an estimate can be
selected but cannot be billed. Era identities are 24 lowercase hex characters, or
explicitly absent. Usage and fee eras are independent. `billing_version` is 1.

Scope is `session` or `attempt`; session ordinals are zero/absent. Preparation
ordinals are strictly increasing; committed dispatch ordinals are consecutive, and only a
committed preparation carries a dispatch ordinal or bills a class. The session partition is the
first row, of kind `session`, and repeats the session origin's instance and lane with no
provider, selected set, resource or transport; an attempt has a selected set and a transport.
Target kinds are `session`, `lane`, `registration`. Transport is absent for a
session, otherwise `prepared`, `committed`, `no_send`. Finality is `complete`,
`partial`, `unknown`. A lane is its instance, U+001F, then a subject; the session origin's lane
has the empty subject and the session origin has no provider. Logical request is `none`,
`host_origin`, or `delivered_preparation`; only the last has a nonzero logical preparation
ordinal, and it equals the final target, which is a committed preparation. A host-origin request
has no final target. `billing_metered` is 1 exactly when the logical request is not `none`.
Fee state is `not_owner`, `charged`, `refunded`, `unknown`; `fee_count` is 1 exactly when it is
`charged`. Disposition is `end`, `failed`, `cancel`, `recovered_running`; only cancel carries a
nonempty reason. Recovered unresolved fees remain unknown without rewriting the terminal
disposition.

A verifier refuses a whole line that breaks any of these rules or the bounds below before it
compares the fingerprint; a line it accepts is one the node could have sealed.

## Journal and read contract

Journal fields use existing u32 big-endian byte lengths, and u64 big-endian
numbers. Header: text `audit.billing_line.v1`, text `busbar.audit.billing_link.v1`, seq, raw prev32,
raw hash32, linked_ms. Then existing V8 journal content through attempts_total,
mandatory records block, billing tables, the optional delivery tail, the optional
minted-via tail (text `minted_via`, then `minted_via_issuer` and
`minted_via_client`, each at most 4096 bytes, framed in the digest after the
delivery tail as in V7), EOF. The recipe domain is supplied by
the header, not duplicated in the journal content. Wrong recipe/tag pairing,
extra bytes, noncanonical options or invalid bounds refuse the entire record.

Bounds: 256 attempts plus one session; 64 classes per partition and in their
distinct union; 4096 bytes per identity; 64 bytes per class using `[a-z0-9_.:]`;
at most 8 labels; 4 MiB canonical billing extension (four bytes before each text, eight per
number, as the journal frames it); 16 MiB complete V9 journal body. Collections
and strings are bounded before allocation. There is no truncation or aggregate
pricing fallback. Full body writing is bounded before extending its buffer.

The audit export includes both full arrays and the mandatory records fields.
Admin `/records` emits `busbar.billing_unit_record.v1` with structured `billing` evidence
only for V9. Each partition is priced with its captured lane and exact usage era;
the fee uses its original lane/base and exact fee era. Missing original entry
identity, conflicting effective date, unpriced class, arithmetic overflow, or
unknown fee withholds the total. Exact component amounts are summed before one
nano-unit projection. Component `priced_by` identities remain separate; the
legacy scalar is set only when every priced term uses the same entry.

V2/V4/V5/V6/V7/V8 framing and journal bytes remain unchanged. Their optional
records tail remains optional. Old item JSON omits `billing` entirely.

Selected activation also requires the explicit backend v2 registration,
complete immutable producer mapping, durable fee completion, and shared
authenticated coverage producer. The standalone verifier grammar is this page:
`busbar-audit-verify` checks V9 lines by it. These are integration dependencies;
this schema does not grant checkpoint-retirement authority.
