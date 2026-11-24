# Rebuilding a plugin against the 1.6.0 SDK

A 1.5.5 plugin does not load in 1.6.0: rebuild it against the 1.6.0 SDK, `busbar-plugin-abi`. Linked
and dropped-in plugins use the same interface. An image whose versions do not agree with the engine
is refused at admission, before its library is loaded or the plugin opens.

Operators keep the normal startup migration path. Rebuilding a plugin is an author task; it
does not introduce a separate operator migration tool. See [migration](migration-1.6.md).

## Contract versions

Each contract has a version `first.second`: the core contract and each of the seven kind contracts
has its own (`busbar_plugin_abi::versions`). The first number moves when something existing is
changed or removed; the second when something is added. In 1.6.0:

| Contract | Kind code | First number |
|---|---|---|
| core | | 2 |
| store | 1 | 3 |
| secret | 2 | 2 |
| auth | 3 | 3 |
| hook | 4 | 2 |
| export | 5 | 3 |
| plane | 6 | 1 |
| transport | 7 | 1 |

The loader reads the image's stamp and admits it only when, for core and then its kind, the first
number equals the engine's, the second is not above the engine's, and the fingerprint is exactly
that version's (`crates/plugin-loader/src/admit.rs`). Use the SDK constants rather than copying
numbers. The new 1.6.0 interface items are listed in
[plugin interface 1.6 growth](plugin-interface-1.6-growth.md).

Auth: the `Auth` trait gained the optional `frame` method (`M_FRAME`, slot 5). Its SDK default answers
unsupported, so an auth image without a `STYLE_FRAME` style needs no code change; it only re-packs against
the new auth fingerprint. A `STYLE_FRAME` style also states `STYLE_PER_REQUEST`, answers `CHAIN_SEED` from
`outbound`, and implements `frame` (FR_OUT and FR_CHAIN_NEXT).
The trait also keeps `verify_io` (`M_VERIFY_IO`, slot 6): the verify an image declares instead of `verify`
when its check needs I/O. It receives the request as records (Q_METHOD, Q_PATH, Q_QUERY, Q_AUTHORITY, one
PAIR per header, Q_PEER, Q_TLS_CERT, Q_BODY, Q_ISSUED after an ISSUED_WANTED lookup, then FACT(F_NOW_S)) and
answers as `verify` does.

## One header, one symbol

A plugin's only busbar dependency is `busbar-plugin-abi`; its one busbar dev-dependency is the test
host, `busbar-plugin-test`. It cannot depend on another plugin, the loader, the kernel or a core
adapter.

The complete glue for a plugin is:

- the kind trait (`busbar_plugin_abi::{Store, Secret, Auth, Hook, Export, Plane, Transport}`) and
  `busbar_plugin_abi::plugin::Open`, implemented by the plugin's type;
- `busbar_plugin_abi::plugin!(<Kind>, <Type>)` in the logic crate, which emits the stamp, the kind
  table and `pub static PLUGIN`. Optional arms, in this order: `engine_min`, `engine_max`,
  `out_of_process`, `former_names`, `name`;
- `busbar_plugin_abi::export!(<logic crate>::PLUGIN)` in the dropped-in `cdylib` crate only, which
  emits the one exported symbol, `busbar_plugin`.

A linked build registers `&<logic crate>::PLUGIN` with the loader and exports no symbol. The usual
layout is a logic rlib that forbids `unsafe` and exports nothing, beside a thin `cdylib` crate whose
only line of glue is `export!`; it also forbids `unsafe`, because the macro carries the one
`#[unsafe(no_mangle)]` token.

Build with `panic = "unwind"` (the default). The SDK's entry shims catch a panic and report it as a
fault rather than unwinding across the boundary.

## Kind-bound access

The host issues caller identity. Plugins cannot construct its namespace or incarnation authority or
mint a kernel seal. Host calls check the bound kind, lifecycle phase and instance before they run;
C and raw ABI callers meet the same checks. Revoked or stale handles do not regain authority on
reopen.

## Preserve custody and domain ownership

Secret-bearing buffers use the SDK's wiping storage (`busbar_plugin_abi::secure`). Return opaque held
values and release readable material as soon as the operation permits. Do not duplicate readable
token storage or turn secrets into ordinary request headers when the host's credential mechanism
applies.

A store implements native persistence primitives, not accounting, credential revocation or plane
rules. Core prepares operations and owns replay, arithmetic and domain relationships. Plugins do
not know which other plugin consumes their output. Automatic migration coordination belongs to
core's migration path; a store supplies its native inspection and bootstrap adapter.

## Hook signal, export stream and export field names

A hook plugin that requests signals, and an export plugin that names streams or reads record fields, rebuild against these 1.6.0 names. Core names kinds, never a plugin, so the names that carried a plugin word changed; each 1.5.5 name has exactly one row (the same table, `abi-1.5.5-to-1.6.0.tsv`, is checked against the code by `abi_1_5_5_wire_mapping`). Export stream ids (`STREAM_*`) and field bits do not move: `STREAM_DECISIONS` is `STREAM_ROUTING` (4), `STREAM_PROMPTS` is `STREAM_REQUEST_CONTENT` (7), `STREAM_COMPLETIONS` is `STREAM_RESPONSE_CONTENT` (8). Hook signal bits after the removed `request_tool_count` move down by one, and the hook view no longer carries `REQUEST_HAS_TOOLS` or the `PJ_TOOL_COUNT` fact; a plane that has such a count states it as its own projection field. A hook that answers with a `rewrite` reply names its injected definitions array `definitions`, not `tools`: the reply may carry only `messages` and `definitions`, and a 1.5.5 image that still writes `tools` (even `"tools": []`) has its whole rewrite refused, so the hook's failure policy applies. Rebuild such a hook before upgrading.

| Vocabulary | 1.5.5 name | 1.6.0 name | 1.6.0 number | Note |
|---|---|---|---|---|
| export-stream | `metrics` | `metrics` | 0 | unchanged |
| export-stream | `logs` | `logs` | 1 | unchanged |
| export-stream | `traces` | `traces` | 2 | unchanged |
| export-stream | `costs` | `costs` | 3 | unchanged |
| export-stream | `decisions` | `routing` | 4 | renamed |
| export-stream | `events` | `events` | 5 | unchanged |
| export-stream | `identity` | `identity` | 6 | unchanged |
| export-stream | `prompts` | `request_content` | 7 | renamed; reserved, never produced, superseded by content; number 7/8 kept |
| export-stream | `completions` | `response_content` | 8 | renamed; reserved, never produced, superseded by content; number 7/8 kept |
| export-field | `correlation_id` | `correlation_id` | 0 | unchanged |
| export-field | `ts` | `ts` | 1 | unchanged |
| export-field | `ingress_protocol` | `ingress_protocol` | 2 | unchanged |
| export-field | `pool` | `member_set` | 3 | renamed |
| export-field | `model_requested` | `member_requested` | 4 | renamed |
| export-field | `model_served` | `member_served` | 5 | renamed |
| export-field | `provider` | `provider` | 6 | unchanged |
| export-field | `outcome` | `outcome` | 7 | unchanged |
| export-field | `status` | `status` | 8 | unchanged |
| export-field | `latency_ms` | `latency_ms` | 9 | unchanged |
| export-field | `trace_id` | `trace_id` | 10 | unchanged |
| export-field | `span_id` | `span_id` | 11 | unchanged |
| export-field | `parent_span_id` | `parent_span_id` | 12 | unchanged |
| export-field | `name` | `name` | 13 | unchanged |
| export-field | `start` | `start` | 14 | unchanged |
| export-field | `duration_us` | `duration_us` | 15 | unchanged |
| export-field | `ingress` | `ingress` | 16 | unchanged |
| export-field | `op` | `op` | 17 | unchanged |
| export-field | `lane` | `lane` | 18 | unchanged |
| export-field | `model` | `member` | 19 | renamed |
| export-field | `tokens_in` | `units_in` | 20 | renamed |
| export-field | `tokens_out` | `units_out` | 21 | renamed |
| export-field | `cost_cents` | `cost_cents` | 22 | unchanged |
| export-field | `subject` | `subject` | 23 | unchanged |
| export-field | `identity_provider` | `identity_provider` | 24 | unchanged |
| export-field | `key_id` | `key_id` | 25 | unchanged |
| export-field | `groups` | `groups` | 26 | unchanged |
| export-field | `candidates` | `candidates` | 27 | unchanged |
| export-field | `excluded` | `excluded` | 28 | unchanged |
| export-field | `selected` | `selected` | 29 | unchanged |
| export-field | `failovers` | `failovers` | 30 | unchanged |
| export-field | `hooks` | `hooks` | 31 | unchanged |
| export-field | `seq` | `seq` | 32 | unchanged |
| export-field | `prev_hash` | `prev_hash` | 33 | unchanged |
| export-field | `kind` | `kind` | 34 | unchanged |
| export-field | `actor` | `actor` | 35 | unchanged |
| export-field | `resource` | `resource` | 36 | unchanged |
| export-field | `messages` | `request_items` | 37 | renamed |
| export-field | `content` | `content` | 38 | unchanged |
| export-field | `finish_reason` | `end_reason` | 39 | renamed |
| hook-signal | `requested_model` | `requested_member` | 0 | renamed |
| hook-signal | `request_total_chars` | `request_total_chars` | 1 | unchanged |
| hook-signal | `request_message_count` | `request_message_count` | 2 | unchanged |
| hook-signal | `request_tool_count` | removed | - | removed from core: no generic meaning; a plane that has a count of declared definitions states it as its own projection field |
| hook-signal | `request_system_chars` | `request_system_chars` | 3 | unchanged |
| hook-signal | `candidate_breaker_state` | `candidate_breaker_state` | 4 | unchanged |
| hook-signal | `candidate_error_rate` | `candidate_error_rate` | 5 | unchanged |
| hook-signal | `candidate_latency_p95_ms` | `candidate_latency_p95_ms` | 6 | unchanged |
| hook-signal | `routing_policy` | `routing_policy` | 7 | unchanged |
| hook-signal | `response_tokens_out` | `response_units_out` | 8 | renamed |
| hook-reply | `messages` | `messages` | 0 | unchanged |
| hook-reply | `tools` | `definitions` | 1 | renamed: rewrite reply key; a reply still carrying the old key is refused, never ignored |
| hook-budget | `bucket_id` | `bucket_id` | 0 | unchanged |
| hook-budget | `budget_group` | `budget_group` | 1 | unchanged |
| hook-budget | `pool` | `member_set` | 2 | renamed: the budget bucket's member-set scope in the hook routing context (`context.budget[]`); absent on a group-wide bucket, as in 1.5.5 |
| hook-budget | `spend_micros_at_current_rate` | `spend_micros_at_current_rate` | 3 | unchanged |
| hook-budget | `remaining_micros` | `remaining_micros` | 4 | unchanged |
| hook-budget | `window_start` | `window_start` | 5 | unchanged |
| hook-budget | `budget_period` | `budget_period` | 6 | unchanged |

## Build and test

Pin `busbar-plugin-abi` and `busbar-plugin-test` to one immutable engine revision, and record it in
`.busbar-ref`. Keep manifests and lockfiles coherent with that revision. Do not use sibling checkout
overrides in committed plugin manifests.

`busbar-plugin-test` runs one suite per kind against the plugin's own static and against its built
`cdylib` through real admission. Build the cdylib first and supply its path in
`BUSBAR_PLUGIN_CDYLIB`; a missing library is a failure, not a skipped test.

These boundaries prevent accidental architectural coupling and enforce runtime authority at the
ABI. Native plugins remain trusted native code; this is not a sandbox for intentionally hostile
machine code.
