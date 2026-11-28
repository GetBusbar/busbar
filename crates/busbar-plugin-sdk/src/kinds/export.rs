// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The export kind: the `Export` trait and the `export` module (IF §8, §10.4), one `kind!` block (W1-A4b).

crate::kind! {
    /// An exporter ships what core hands it. Core owns batching, retries, backoff, drop policy and which streams go where.
    /// Round 33: core also mints every delivery's identity and decides custody; the plugin reports the level it reached.
    pub trait Export: kind = 5, abi = 3 {
        views {
        }
        pods {
        pub struct Ack {
            pub accepted: u64,
        }
        /// Tail = nested: M_NAME text, M_HELP text, M_SAMPLE*.
        pub struct FamilyRec {
            pub kind: u32,
            pub _r: u32,
        }
        /// Tail = nested M_LABEL* (pair shape). role = SAMPLE_*; bound = the bucket `le` (SAMPLE_BUCKET) or the
        /// quantile `q` (SAMPLE_QUANTILE), NaN otherwise.
        pub struct SampleRec {
            pub value: f64,
            pub bound: f64,
            pub ts_ms: u64,
            pub role: u32,
            pub _r: u32,
        }
        /// Describe: one pull scope core serves. Tail = the path core mounts it at (`/metrics`, `/metrics/hooks`).
        pub struct ScopeRec {
            pub scope: u32,
            pub _r: u32,
        }
        /// Describe: what this exporter needs core's metric recorder to keep for it (clamped by core).
        pub struct RecorderRec {
            pub retention_s: u64,
            pub key_gauge_limit: u64,
        }
        /// Round 7. `deliver` answer: "append to my bound destination `dest`" (a `{"$dest": n}` handle from
        /// the instance's own config, §12.7). Tail = the bytes to append; an **empty tail = the delivered
        /// batch exactly as core handed it** (no copy through the plugin). Core appends on its host disk lane
        /// to the operator's path, rotating by `rotate_mb` and pruning to `keep` by core policy (§12.21);
        /// the plugin never sees the path, a file handle or the outcome. At most one APPEND per answer.
        pub struct AppendRec {
            pub dest: u32,
            pub _r: u32,
        }
        /// Round 33. The custody a sink reached, `level` = CUSTODY_*. In a `deliver` answer it covers
        /// `lines[0..accepted]`, the prefix the ACK covers; `recheck_s > 0` = "ask me again with `confirm` in about
        /// that many seconds" (only from an image that declared M_CONFIRM). In a `confirm` answer it covers that
        /// delivery's prefix. In an `open` answer (written by `Open::settled`, §7.2) it is the instance's ceiling:
        /// the highest level its settings can reach, `recheck_s` 0.
        pub struct CustodyRec {
            pub level: u32,
            pub recheck_s: u32,
        }
        /// Round 33. Describe: how many deliveries this instance holds pending custody at most, 1 to PENDING_CAPACITY_MAX
        /// (4096); core refuses a value above it at admit and never clamps.
        pub struct DeliveryRec {
            pub pending_capacity: u64,
        }
        /// Row 21 (INTERFACE-MOVE, designer 2 14:00 (a)-(h), Q5 14:18). The head of one audit batch, the first
        /// record of a `deliver` on STREAM_AUDIT, followed by one TEXT record per line in position order, each the
        /// line exactly as `/audit/range` publishes it (the same JSON envelope; the line carries its own `hash`).
        /// `node` = the ONE stable node identity at its full width (W2: the 128-bit id kept in the data dir,
        /// NODE-IDENTITY; never a truncated form; it alone keys the chain, so two deployments on one sink never
        /// collide); `first..=last` = the batch's positions (from 1, contiguous: `lines`
        /// = last - first + 1); `prev_hash` = the hash of the line at `first - 1` (all zero at position 1);
        /// `last_hash` = the hash of the line at `last`, the batch's commitment (there is no separate batch hash:
        /// the last line is a signed stamp and its hash commits to every line before it). Core finished the chain
        /// before the batch left; the exporter stores the lines opaque and alters none.
        pub struct AuditBatchRec {
            pub node: [u8; 16],
            pub first: u64,
            pub last: u64,
            pub prev_hash: [u8; 32],
            pub last_hash: [u8; 32],
        }
        /// Row 21. A position on one node's chain: `hash` = the hash of the line at `position`. In AUDIT_ACK it
        /// repeats the batch's (node, last, last_hash); in AUDIT_GAP and AUDIT_HEAD it is the head the exporter
        /// holds (position 0 with an all-zero hash = it holds nothing for `node`).
        pub struct AuditMarkRec {
            pub node: [u8; 16],
            pub position: u64,
            pub hash: [u8; 32],
        }
        /// Row 21. Describe: the image carries the audit stream, and the largest batch it takes (core splits to
        /// fit): `max_bytes` = the sum of the line bodies, `max_lines` = the line count, stamp included (>= 2).
        pub struct AuditBoundsRec {
            pub max_bytes: u64,
            pub max_lines: u32,
            pub _r: u32,
        }
        }
        tags {
            ACK = 0x0100;
            CONTENT_TYPE = 0x0101;
            BODY = 0x0102;
            /// Round 7: deliver answer, file sink (AppendRec + tail). Followed by ACK.
            APPEND = 0x0103;
            /// Round 33: CustodyRec. Optional after ACK in a `deliver` answer (never after APPEND); exactly one in a
            /// `confirm` answer; optional and last in an export `open` answer. Absent from a `deliver` answer = ACCEPTED.
            CUSTODY = 0x0104;
            /// Row 21, the acknowledged audit stream (designer 2 14:00 (a)-(h)). Request: AuditBatchRec, first in a
            /// `deliver` on STREAM_AUDIT, then the lines (TEXT*). Only to an image that stated D_AUDIT.
            AUDIT_BATCH = 0x0105;
            /// Answer, AuditMarkRec = (node, last, last_hash) of the batch: DURABLE. The exporter answers it only
            /// when the bytes survive its own crash and read back in order (a remote sink: after the remote's own
            /// durable acknowledgement). A file sink answers APPEND{dest} (empty tail: the lines verbatim) then
            /// AUDIT_ACK, and core's disk lane makes the append durable (file and directory synced) before core
            /// counts it. An AUDIT_ACK that repeats anything else is a fault of the instance, never durable. All or
            /// nothing; idempotent on (node, first): a batch the sink already holds whole is acknowledged without a
            /// second write, one it holds in part is completed or replaced, never appended twice.
            AUDIT_ACK = 0x0106;
            /// Answer, AuditMarkRec = the head the exporter holds for the batch's node: the batch does not continue
            /// it (first or prev_hash differ). Core resends from that head or writes a signed break notice; it
            /// never reissues a position. W3: the head is valid only strictly behind the batch's predecessor
            /// (position < first - 1; position 0 = nothing held, all-zero hash only); (last, last_hash) reads as
            /// AUDIT_ACK (the sink already holds the batch whole); any other head is a fault of the instance.
            AUDIT_GAP = 0x0107;
            /// Answer, empty body: not durable now (disk full, credentials, remote down). Core keeps the batch and
            /// resends the same bytes; never dropped, never diverted. A REFUSED or FAILED status reads the same;
            /// on STREAM_AUDIT core keeps only the code and records its own fixed text, never the plugin's.
            AUDIT_NOT_DURABLE = 0x0108;
            /// Open answer (written by `Open::settled`, before the optional last CUSTODY): AuditMarkRec, the head
            /// the exporter holds per node, at most AUDIT_HEADS_MAX, one per node, only from an image that stated
            /// D_AUDIT. A node it holds nothing for is not stated. W4 (ruling 15:06): never from a file sink (an
            /// instance with a bound D_DEST_PATH destination): core reads that sink's head from the file itself; a
            /// stated one is a fault and the open fails.
            AUDIT_HEAD = 0x0109;
            /// metric snapshot (core-built): FAMILY*.
            M_FAMILY = 0x0110;
            M_NAME = 0x0111;
            M_HELP = 0x0112;
            M_SAMPLE = 0x0113;
            M_LABEL = 0x0114;
            /// describe: D_STREAMS, D_SCOPE* (ScopeRec + path), D_RECORDER? (RecorderRec). Round 28: D_STREAMS has no
            /// pod; its body is the declared streams as one `u8` STREAM_* id per byte, strictly ascending, each below
            /// STREAM_COUNT and none in RETIRED_STREAMS (so at most STREAM_COUNT - 2 bytes), the same ids dev's
            /// `Tail.streams[]` carried; any other body is DescribeInvalid. At most one D_STREAMS; absent = none. Round 33: D_DELIVERY? (DeliveryRec), declared
            /// exactly when M_CONFIRM is, with STREAM_CONTENT in D_STREAMS and no D_DEST_PATH; else DescribeInvalid.
            D_STREAMS = 0x0180;
            D_SCOPE = 0x0181;
            D_RECORDER = 0x0182;
            D_DELIVERY = 0x0183;
            /// Row 21: AuditBoundsRec. The image carries the audit stream (STREAM_AUDIT) and may be named in
            /// `audit: { to: <instance> }`; at most once, only with M_DELIVER, `max_bytes` > 0, `max_lines` >= 2;
            /// else DescribeInvalid. W5: the largest batch it states, framed (the AUDIT_BATCH record, each line a TEXT
            /// record with its padding), must fit the instance's request buffer (its max_out), else the open fails
            /// (FAULT BadRecords). Absent = the instance can never hold the audit record.
            D_AUDIT = 0x0184;
            /// Export 4.0: the export-only describe item that left the core contract (the generic 0x0048 is
            /// retired there). A config position (RFC 6901 pointer text, `*` = every array element; `""` =
            /// the whole bag) that holds a file-sink destination (`{path, rotate_mb?, keep?}`). Core rewrites
            /// it to `{"$dest": n}` before `check` and `open`.
            D_DEST_PATH = 0x4000;
            /// 1.6 growth: the config position (RFC 6901 pointer text) where core writes the pull scopes its
            /// metric producers declare, before `check` and `open`: a JSON array of `{"scope": n, "path": "/.."}`,
            /// one per scope, in scope order. An image stating it serves exactly those scopes at those paths and
            /// `render` is handed their ids; it states no D_SCOPE and names no scope id or path of its own.
            /// At most once, only with M_RENDER, never beside D_SCOPE; else DescribeInvalid. The operator may not
            /// write that position.
            D_SCOPES_PATH = 0x4001;
            /// The image runs as ONE instance (the door's `one_instance` mark, stated in a MIN-3 describe). Body =
            /// the refusal words: UTF-8 text, non-empty, which core appends after "a second `module: <name>`
            /// instance (already defined as '<first>')." when it refuses a second instance of the module at config
            /// load. At most once; a second, an empty or a non-UTF-8 body is DescribeInvalid. Absent = any number
            /// of instances.
            D_ONE_INSTANCE = 0x4002;
        }
        consts {
            REQUIRED: u64 = 0;
        /// rc.2 HANDSHAKE (generic + kind): the records an export `open` answer may carry after the generic INSTANCE,
        /// CONFIG and CORE_CFG* part, in order: its AUDIT_HEAD run, then at most one last CUSTODY. The generic part
        /// reads this list and names no export tag.
            START_FACTS: &[u16] = &[tag::AUDIT_HEAD, tag::CUSTODY];
        /// Round 28: streams = core's `ExportStream`, same names, same numbers: each id is the stream's discriminant
        /// (ascending sensitivity; a retired id names no stream); round 29: the enum's one home is
        /// `busbar_contract::export_stream::ExportStream` (moved out of the old abi tree by D1a, §8.5). METRICS is a
        /// snapshot; every other stream's batch is JSONL (Q7; TRACES = spans) with core's `fields:` projection
        /// already applied. EVENTS is the hash-chained engine lifecycle and audit chain; IDENTITY is the
        /// pseudonymization switch (a sink without it gets the same records with no subject). F10: ids 7
        /// and 8 are retired (RETIRED_STREAMS); CONTENT is the one content stream (core-built content
        /// events; content lines are `busbar.content.v2`). A subscription to a stream with no producer is refused at config load (dev's HAS NO
        /// PRODUCER rule), CONTENT included in 1.6.0. There is no SEALS or USAGE stream (spend = COSTS); the
        /// audit record is STREAM_AUDIT (row 21), outside D_STREAMS.
            STREAM_METRICS: u32 = 0;
            STREAM_LOGS: u32 = 1;
            STREAM_TRACES: u32 = 2;
            STREAM_COSTS: u32 = 3;
            STREAM_ROUTING: u32 = 4;
            STREAM_EVENTS: u32 = 5;
            STREAM_IDENTITY: u32 = 6;
            STREAM_CONTENT: u32 = 9;
        /// One past the highest stream id: the size of the dense id space (the `u8` D_STREAMS ids, the bit
        /// `1 << id` of the stream mask, the `[_; STREAM_COUNT]` counters). Not a count of live streams: the
        /// retired ids hold their slots.
            STREAM_COUNT: u32 = 10;
        /// F10 (PM ruling): the stream ids retired from the interface, never given to another stream. 7 and 8
        /// were 1.5.5's `prompts` and `completions` (one plane's content shape, never produced; CONTENT is the
        /// one content stream). An image that names a retired id in D_STREAMS is DescribeInvalid.
            RETIRED_STREAMS: &[u32] = &[7, 8];
        /// Row 21: the acknowledged audit stream. Declared by D_AUDIT, never in D_STREAMS (it is outside the
        /// `streams:` projection: `audit: { to: <instance> }` routes it). A `deliver` on it carries AUDIT_BATCH then
        /// the lines, `delivery` 0 and `attempt` 0 (the batch is named by (node, first) and a retry is the same
        /// bytes); its answer is AUDIT_ACK, APPEND then AUDIT_ACK, AUDIT_GAP or AUDIT_NOT_DURABLE (one of them).
        /// Core sends a node's next batch only after this one is acknowledged (one in flight per node). W1 (designer
        /// 2A 15:27): 0x100, outside the dense D_STREAMS id space (ids 0..STREAM_COUNT, one `u8` each, the bit
        /// `1 << id` of the stream mask), so that space can grow and no projection stream ever collides with it.
            STREAM_AUDIT: u32 = 0x100;
        /// Row 21: the most AUDIT_HEAD records an open answer may carry.
            AUDIT_HEADS_MAX: u32 = 4096;
        /// Round 33, custody levels, ascending (core compares a reported level with the required one; each plugin
        /// documents which levels it can honestly claim).
            CUSTODY_NONE: u32 = 0;
            CUSTODY_ACCEPTED: u32 = 1;
            CUSTODY_DURABLE: u32 = 2;
            CUSTODY_INDEXED: u32 = 3;
            FAMILY_COUNTER: u32 = 1;
            FAMILY_GAUGE: u32 = 2;
            FAMILY_HISTOGRAM: u32 = 3;
            FAMILY_SUMMARY: u32 = 4;
            SAMPLE_VALUE: u32 = 0;
            SAMPLE_BUCKET: u32 = 1;
            SAMPLE_QUANTILE: u32 = 2;
            SAMPLE_SUM: u32 = 3;
            SAMPLE_COUNT: u32 = 4;
        /// pull scopes: the general registry, and the per-hook families (today's /metrics/hooks). 1.6 growth: an
        /// exporter takes the scope ids and paths core hands it at D_SCOPES_PATH instead of naming these.
            SCOPE_METRICS: u32 = 1;
            SCOPE_HOOKS: u32 = 2;
        /// Round 29, describe fact bit (dev's EXT_SPAN_RECORDS): this sink wants full span records on TRACES.
        /// Requires STREAM_TRACES in D_STREAMS (DescribeInvalid otherwise). Intent only; core decides (below).
            FB_SPAN_RECORDS: u64 = 1;
            M_DELIVER: u64 = 1 << 0;
            M_RENDER: u64 = 1 << 1;
            M_CONFIRM: u64 = 1 << 2;
        }
        /// Push one batch of `stream` (a STREAM_* id; round 28: always one this instance declared in D_STREAMS, core's
        /// routing never sends another; row 21: or STREAM_AUDIT to an image that stated D_AUDIT, whose request and
        /// answer grammar is that stream's own, see STREAM_AUDIT). Round 29: on STREAM_TRACES, each line of a batch for an instance whose image
        /// declared FB_SPAN_RECORDS carries the reserved member `span` (the full span record: events, status,
        /// exception data, ns timestamps; dev kernel export/traces.rs SPAN_MEMBER) beside the `fields:` projection;
        /// a sink without the bit never gets `span`, and core records tracing events at all only while at least one
        /// running sink declared it. Answer: ACK{accepted} (a prefix; core retries or drops the rest per policy). A file
        /// sink answers APPEND{dest} (empty tail = this batch verbatim) then ACK{accepted}; core does the append,
        /// rotation and retention (§12.21) and owns the open/append/rotate failure audit codes. A file sink never
        /// opens a path (I1).
        /// Round 33. `delivery` is core-minted, never 0 and never time-derived: it names this line set, so
        /// `(delivery, i)` is a stable per-line key (an idempotency key, a document id). A resend of the same lines
        /// keeps `delivery`, with `attempt` + 1; after ACK{accepted} the prefix keeps `delivery` and the rest is a new
        /// line set with a fresh `delivery` and `attempt` = this one's + 1. `attempt` is 1 on first send; > 1 = the
        /// sink may hold these lines already. Answer: ACK CUSTODY? or APPEND ACK. Core decides custody: required is
        /// CUSTODY_ACCEPTED on every stream but STREAM_CONTENT (whose level is the sink's configured one, 1.6.x);
        /// at or above required `recheck_s` is ignored; a file sink's custody is always ACCEPTED (the disk lane does
        /// not sync). On STREAM_CONTENT, and on every `confirm`, core keeps only a Fail's code and facts and records
        /// its own fixed text, never the plugin's (content never enters engine records). Round 34: an ERROR number
        /// on those answers is accepted and dropped (no `plugin_diag`), never FAULT.
        async fn deliver(&self, h: &'static Host, stream: u32, delivery: u64, attempt: u32, lines: u32, batch: ChainBytes) -> Result<Reply, Fail> { let _ = (h, stream, delivery, attempt, lines, batch); Err(crate::fail::Fail::unsupported()) }
        /// Pull exporters: render the snapshot of one declared `scope` (D_SCOPE) that core serves at that scope's
        /// path (core owns the listener, the route and its auth). Answer: CONTENT_TYPE, BODY.
        sync fn render(&self, h: &Host, scope: u32, snapshot: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, scope, snapshot, out); Err(crate::fail::Fail::unsupported()) }
        /// Round 33. Bytes-free re-check of an earlier delivery whose answer said `recheck_s > 0`: the plugin finds
        /// `delivery` in its own pending map (at most `pending_capacity` entries) and asks its sink (a Need). It never
        /// resends (I3). Answer: exactly one CUSTODY. CUSTODY_NONE = no record: core resends that prefix with
        /// `deliver`, same `delivery`, `attempt` + 1. Declared after `render`: M_CONFIRM = 1 << 2, no bit moves.
        async fn confirm(&self, h: &'static Host, delivery: u64) -> Result<Reply, Fail> { let _ = (h, delivery); Err(crate::fail::Fail::unsupported()) }

        extras {
            /// rc.2 HANDSHAKE ("a plugin is generic + kind"): the export kind's own describe items, written through
            /// the generic `Describe` (which holds no kind item). An export plugin writes
            /// `use busbar_plugin_sdk::export::DescribeExt as _;` and calls them on its `Describe` as before.
            pub trait DescribeExt {
                /// Round 7: a config position that holds a file-sink destination (D_DEST_PATH; `""` = the whole
                /// bag). Core binds it to `{"$dest": n}` (§12.7); embed `DEST_SCHEMA` there in D_SCHEMA.
                fn dest_path(&mut self, pointer: &'static str) -> &mut Self;
                /// 1.6 growth: the config position where core writes the pull scopes its metric producers declare
                /// (D_SCOPES_PATH, `[{"scope": n, "path": "/.."}]`); state no D_SCOPE with it. D_SCHEMA states
                /// `{"type": "array", "items": {"type": "object"}}` there.
                fn scopes_path(&mut self, pointer: &'static str) -> &mut Self;
                /// This image runs as one instance (D_ONE_INSTANCE). `words` is the reason core gives the operator
                /// who configures a second one.
                fn one_instance(&mut self, words: &'static str) -> &mut Self;
            }

            impl DescribeExt for crate::plugin::Describe<'_> {
                fn dest_path(&mut self, pointer: &'static str) -> &mut Self {
                    self.item_text(tag::D_DEST_PATH, pointer)
                }
                fn scopes_path(&mut self, pointer: &'static str) -> &mut Self {
                    self.item_text(tag::D_SCOPES_PATH, pointer)
                }
                fn one_instance(&mut self, words: &'static str) -> &mut Self {
                    self.item_text(tag::D_ONE_INSTANCE, words)
                }
            }

            /// The host side of the export kind: a typed face over busbar-ffi's `Instance` (IF §10.4).
            /// `live` points into the plugin image and is valid because `inst` holds the image (I13).
            #[cfg(feature = "host")]
            pub struct Proxy {
                /// Declared first so it drops first: `inst`'s `Drop` then holds the last `Arc` of the live instance
                /// and runs `close` under the entry guard as this instance's slot (C-CLOSE-LOG, 632805ee11).
                live: std::sync::Arc<crate::ffi::host::Instance<Marker>>,
                inst: std::sync::Arc<crate::host_side::driver::Instance>,
            }

            #[cfg(feature = "host")]
            impl Proxy {
                /// Bind. Done by the loader only, after admit; None when `inst` is not an export instance.
                pub fn bind(inst: std::sync::Arc<crate::host_side::driver::Instance>) -> Option<Self> {
                    let live = inst.live::<Marker>()?;
                    Some(Proxy { inst, live })
                }

                pub fn instance(&self) -> &std::sync::Arc<crate::host_side::driver::Instance> {
                    &self.inst
                }

                pub fn deliver<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                    stream: u32,
                    delivery: u64,
                    attempt: u32,
                    lines: u32,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(&self.inst, drv, proxy::entry(M_DELIVER), req, move |req, lease| {
                        let _ = req;
                        let (bufs, at) = proxy::staged(req);
                        self.live
                            .start(
                                slot::deliver,
                                bufs,
                                |b, cross| {
                                    pack::deliver(crate::host_side::proxy::now(), stream, delivery, attempt, lines, b.get(at), cross)
                                },
                                lease,
                            )
                            .into()
                    })
                }

                pub fn render<'o>(
                    &self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    scope: u32,
                    snapshot: &[u8],
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    use crate::types::Bytes;
                    crate::host_side::proxy::sync(&self.inst, crate::host_side::proxy::entry(M_RENDER), buf, |lease| {
                        pack::render(crate::host_side::proxy::now(), scope, Bytes::new(snapshot), |call| {
                            self.live.call(slot::render, call, lease)
                        })
                    })
                }

                pub fn confirm<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                    delivery: u64,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(&self.inst, drv, proxy::entry(M_CONFIRM), req, move |req, lease| {
                        let _ = req;
                        self.live
                            .start(
                                slot::confirm,
                                crate::ffi::host::ChainBufs::new(),
                                |_, cross| pack::confirm(crate::host_side::proxy::now(), delivery, cross),
                                lease,
                            )
                            .into()
                    })
                }

            }
        }
    }
}

// Row 21 W1: the audit stream is never a dense STREAM_* id (D_STREAMS, the `u8` pump id, the `[_; STREAM_COUNT]`
// counters); STREAM_COUNT may grow up to it, never onto it.
const _: () = assert!(export::STREAM_COUNT < export::STREAM_AUDIT);
const _: () = assert!(export::STREAM_AUDIT > u8::MAX as u32);
