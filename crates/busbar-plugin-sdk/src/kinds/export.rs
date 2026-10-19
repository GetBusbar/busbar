// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Export plugin kind (`Export` trait, `export` module, wire records, and host proxy).

crate::kind! {
    /// Exporter shipping telemetry/audit batches or rendering pull snapshots; core owns batching, retries, and custody policy.
    pub trait Export: kind = 5, abi = 3 {
        views {
        }
        pods {
        pub struct Ack {
            pub accepted: u64,
        }
        /// Metric family header (tail = nested `M_NAME`, `M_HELP`, `M_SAMPLE*`).
        pub struct FamilyRec {
            pub kind: u32,
            pub _r: u32,
        }
        /// Metric sample (`role` = `SAMPLE_*`; `bound` = bucket `le` or quantile `q`, `NaN` otherwise; tail = `M_LABEL*`).
        pub struct SampleRec {
            pub value: f64,
            pub bound: f64,
            pub ts_ms: u64,
            pub role: u32,
            pub _r: u32,
        }
        /// Pull scope declaration (tail = mount path).
        pub struct ScopeRec {
            pub scope: u32,
            pub _r: u32,
        }
        /// Recorder retention and key-gauge limit request (clamped by core).
        pub struct RecorderRec {
            pub retention_s: u64,
            pub key_gauge_limit: u64,
        }
        /// File-sink append intent targeting bound `{"$dest": n}` (empty tail appends delivered batch verbatim; max one per answer).
        pub struct AppendRec {
            pub dest: u32,
            pub _r: u32,
        }
        /// Custody level reached (`CUSTODY_*`) and optional `confirm` recheck delay in seconds (`0` in `open` ceiling).
        pub struct CustodyRec {
            pub level: u32,
            pub recheck_s: u32,
        }
        /// Maximum pending-custody deliveries held by this instance (`1..=4096`; never clamped).
        pub struct DeliveryRec {
            pub pending_capacity: u64,
        }
        /// Head of an acknowledged audit batch on `STREAM_AUDIT` (`node` = 128-bit node id, contiguous `first..=last`, followed by `TEXT*` lines).
        pub struct AuditBatchRec {
            pub node: [u8; 16],
            pub first: u64,
            pub last: u64,
            pub prev_hash: [u8; 32],
            pub last_hash: [u8; 32],
        }
        /// Chain head position for `node` (`position == 0` with zero hash means nothing held).
        pub struct AuditMarkRec {
            pub node: [u8; 16],
            pub position: u64,
            pub hash: [u8; 32],
        }
        /// `D_AUDIT` bounds: max batch payload bytes and line count (`>= 2`, stamp included).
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
            APPEND = 0x0103;
            /// Optional after `ACK` in `deliver` (absent = `ACCEPTED`), required in `confirm`, optional last in `open`.
            CUSTODY = 0x0104;
            /// Acknowledged audit stream request/answer records (`AUDIT_ACK` requires crash-durable persistence; `AUDIT_GAP` must be strictly behind `first - 1`).
            AUDIT_BATCH = 0x0105;
            AUDIT_ACK = 0x0106;
            AUDIT_GAP = 0x0107;
            AUDIT_NOT_DURABLE = 0x0108;
            /// Per-node durable head reported in `open` (`D_AUDIT` non-file sinks only; max `AUDIT_HEADS_MAX`).
            AUDIT_HEAD = 0x0109;
            M_FAMILY = 0x0110;
            M_NAME = 0x0111;
            M_HELP = 0x0112;
            M_SAMPLE = 0x0113;
            M_LABEL = 0x0114;
            /// Describe items: strictly ascending `u8` stream IDs, pull scopes, recorder hints, pending-delivery capacity, and audit bounds.
            D_STREAMS = 0x0180;
            D_SCOPE = 0x0181;
            D_RECORDER = 0x0182;
            D_DELIVERY = 0x0183;
            D_AUDIT = 0x0184;
            /// RFC 6901 pointer to file-sink destinations rewritten to `{"$dest": n}` before `check`/`open`.
            D_DEST_PATH = 0x4000;
            /// RFC 6901 pointer where core injects pull scopes (`[{"scope", "path"}]`; mutually exclusive with `D_SCOPE`).
            D_SCOPES_PATH = 0x4001;
            /// Singleton-instance marker; body is the refusal suffix shown when a second instance is configured.
            D_ONE_INSTANCE = 0x4002;
        }
        consts {
            REQUIRED: u64 = 0;
            /// Trailing kind-specific facts permitted in an export `open` answer.
            START_FACTS: &[u16] = &[tag::AUDIT_HEAD, tag::CUSTODY];
            /// Export stream IDs (`7` and `8` retired; `STREAM_AUDIT` sits outside the dense `u8` space).
            STREAM_METRICS: u32 = 0;
            STREAM_LOGS: u32 = 1;
            STREAM_TRACES: u32 = 2;
            STREAM_COSTS: u32 = 3;
            STREAM_ROUTING: u32 = 4;
            STREAM_EVENTS: u32 = 5;
            STREAM_IDENTITY: u32 = 6;
            STREAM_CONTENT: u32 = 9;
            STREAM_COUNT: u32 = 10;
            RETIRED_STREAMS: &[u32] = &[7, 8];
            STREAM_AUDIT: u32 = 0x100;
            AUDIT_HEADS_MAX: u32 = 4096;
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
            SCOPE_METRICS: u32 = 1;
            SCOPE_HOOKS: u32 = 2;
            /// Opt into full `span` objects on `STREAM_TRACES` (requires `STREAM_TRACES` in `D_STREAMS`).
            FB_SPAN_RECORDS: u64 = 1;
            M_DELIVER: u64 = 1 << 0;
            M_RENDER: u64 = 1 << 1;
            M_CONFIRM: u64 = 1 << 2;
        }
        /// Deliver one batch for `stream` (`delivery` is a stable core-minted idempotency ID; `STREAM_AUDIT` uses `AUDIT_*` answers).
        async fn deliver(&self, h: &'static Host, stream: u32, delivery: u64, attempt: u32, lines: u32, batch: ChainBytes) -> Result<Reply, Fail> { let _ = (h, stream, delivery, attempt, lines, batch); Err(crate::fail::Fail::unsupported()) }
        /// Render a pull metric snapshot for `scope` (`CONTENT_TYPE`, `BODY`).
        sync fn render(&self, h: &Host, scope: u32, snapshot: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, scope, snapshot, out); Err(crate::fail::Fail::unsupported()) }
        /// Re-check custody for a pending `delivery` without resending bytes (`CUSTODY` answer).
        async fn confirm(&self, h: &'static Host, delivery: u64) -> Result<Reply, Fail> { let _ = (h, delivery); Err(crate::fail::Fail::unsupported()) }

        extras {
            /// Export-specific `Describe` helper methods.
            pub trait DescribeExt {
                /// Declare a file-sink destination pointer (`D_DEST_PATH`).
                fn dest_path(&mut self, pointer: &'static str) -> &mut Self;
                /// Declare the pull-scopes injection pointer (`D_SCOPES_PATH`).
                fn scopes_path(&mut self, pointer: &'static str) -> &mut Self;
                /// Restrict the plugin to a single instance (`D_ONE_INSTANCE`).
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

            /// Host-side typed proxy for an export plugin instance.
            #[cfg(feature = "host")]
            pub struct Proxy {
                // Drop order invariant: drop `live` first so `inst` drops the final `Arc` under the close entry guard.
                live: std::sync::Arc<crate::ffi::host::Instance<Marker>>,
                inst: std::sync::Arc<crate::host_side::driver::Instance>,
            }

            #[cfg(feature = "host")]
            impl Proxy {
                /// Bind to an export instance; returns `None` if `inst` is another kind.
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

// `STREAM_AUDIT` must remain outside the dense `u8` `D_STREAMS` ID space.
const _: () = assert!(export::STREAM_COUNT < export::STREAM_AUDIT);
const _: () = assert!(export::STREAM_AUDIT > u8::MAX as u32);
