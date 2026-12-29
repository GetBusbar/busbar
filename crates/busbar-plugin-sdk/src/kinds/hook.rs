// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook plugin kind (`Hook` trait, `hook` module, wire records, and host proxy).

crate::kind! {
    /// Policy/routing hook offering opinions at decision points; core owns and clamps the final decision.
    pub trait Hook: kind = 4, abi = 2 {
        views {
        }
        pods {
        /// Routing candidate snapshot (`flags` = `C_HAS_*` presence bits; clear bit means no sample).
        /// Tail = nested `C_MEMBER`, `C_PROVIDER`, `C_TIER?`, `C_TAG*`, `C_TAG_PAIR*`, `C_COST_TERM*`.
        pub struct CandidateRec {
            pub index: u32,
            pub flags: u32,
            pub latency_ms: u64,
            /// Remaining request-count budget under `C_HAS_BUDGET` (field name kept for ABI stability).
            pub budget_remaining_micros: i64,
            pub error_rate_ppm: u32,
            pub breaker: u32,
            pub rate_headroom_ppm: u32,
            pub latency_p95_ms: u32,
            pub weight: u32,
            pub available_concurrency: u32,
        }
        /// Applicable budget bucket (tail = nested `B_ID`, `B_PERIOD`, `B_GROUP?`; `flags` = `B_HAS_SPEND?`).
        pub struct BudgetRec {
            pub remaining_micros: i64,
            pub spend_micros_at_current_rate: i64,
            pub window_start_s: u64,
            pub flags: u32,
            pub _r: u32,
        }
        /// Candidate cost recipe term (`price_per_unit` is `NaN` with `COST_UNPRICED`; tail = class text).
        pub struct CostTermRec {
            pub price_per_unit: f64,
            pub expected_units: f64,
            pub flags: u32,
            pub _r: u32,
        }
        pub struct Verdict {
            pub verb: u32,
            pub reject_status: u32,
        }
        pub struct Points {
            pub mask: u32,
            pub _r: u32,
        }
        }
        tags {
            CANDIDATE = 0x0100;
            C_PROVIDER = 0x0102;
            C_TAG = 0x0103;
            C_COST_TERM = 0x0104;
            BODY = 0x0105;
            C_TIER = 0x0106;
            BUDGET = 0x0107;
            B_ID = 0x0108;
            B_PERIOD = 0x0109;
            B_GROUP = 0x010A;
            /// Verdict records (`REWRITE` is `CONVERSATION` JSON at request stage, or raw wire bytes at `STAGE_SEND`/`STAGE_OUTPUT` under `GRANT_RW`).
            VERDICT = 0x0110;
            ORDER = 0x0111;
            RESTRICT = 0x0112;
            MESSAGE = 0x0113;
            REWRITE = 0x0114;
            /// Decision points served by this hook.
            D_POINTS = 0x0180;
            /// Routing-strategy word answered at `POINT_ROUTE` (`[a-z][a-z0-9_-]{0,31}`, max 8).
            D_WORD = 0x0181;
            /// Nested in `CANDIDATE`: member name and `capacity.<name>=<n>` attribute pairs.
            C_MEMBER = 0x010C;
            C_TAG_PAIR = 0x010D;
            /// Plane projection field pair and content document (`FB_WANTS_CONTENT`).
            P_FIELD = 0x0115;
            CONTENT = 0x0116;
        }
        consts {
            REQUIRED: u64 = 0;
            POINT_ROUTE: u32 = 1;
            POINT_REWRITE: u32 = 2;
            POINT_NOTIFY: u32 = 3;
            VERB_ABSTAIN: u32 = 0;
            VERB_PREFER: u32 = 1;
            VERB_PRIORITIZE: u32 = 2;
            VERB_RESTRICT: u32 = 3;
            VERB_REJECT: u32 = 4;
            VERB_REWRITE: u32 = 5;
            S_BUDGET_REMAINING_MICROS: u32 = 0x107;
            S_USER_SUBJECT: u32 = 0x108;
            S_ATTEMPT: u32 = 0x109;
            S_PREVIOUS_FAILURE: u32 = 0x10A;
            S_OUTCOME: u32 = 0x10C;
            S_STATUS: u32 = 0x10D;
            S_ROUTING_POLICY: u32 = 0x10E;
            S_SET: u32 = 0x10F;
            S_INGRESS_PROTOCOL: u32 = 0x110;
            S_KEY_ID: u32 = 0x111;
            S_KEY_NAME: u32 = 0x112;
            S_REMAINING_CANDIDATES: u32 = 0x113;
            /// Stage discriminator (`STAGE_*`), present on stage taps and send/output gates.
            S_STAGE: u32 = 0x114;
            STAGE_CANDIDATE: u64 = 1;
            STAGE_ROUTING: u64 = 2;
            STAGE_RESPONSE: u64 = 3;
            /// Output gate/tap stage screening caller-bound output (`VERB_REWRITE` allowed only under `GRANT_RW`).
            STAGE_OUTPUT: u64 = 4;
            /// `CandidateRec.flags` presence bits (`8` and `16` retired).
            C_HAS_LATENCY: u32 = 1;
            C_HAS_BUDGET: u32 = 2;
            C_HAS_RATE_HEADROOM: u32 = 4;
            C_HAS_ERROR_RATE: u32 = 32;
            C_HAS_BREAKER: u32 = 64;
            C_HAS_LATENCY_P95: u32 = 128;
            BREAKER_CLOSED: u32 = 1;
            BREAKER_OPEN: u32 = 2;
            BREAKER_HALF_OPEN: u32 = 3;
            B_HAS_SPEND: u32 = 1;
            /// States that the hook reads `CONTENT`; the operator's grant alone decides whether it is lent.
            FB_WANTS_CONTENT: u64 = 1;
            FB_RETIRED: u64 = 2 | 4;
            USES_CONVERSATION: u64 = crate::vocab::conversation1::FP;
            COST_UNPRICED: u32 = 1;
            M_ON: u64 = 1 << 0;
            M_ON_IO: u64 = 1 << 1;
            S_CONTENT_TYPE: u32 = 0x116;
            S_STAGE_MEMBER: u32 = 0x117;
            S_GROUP: u32 = 0x118;
            /// Retired signal/flag numbers kept to prevent reuse.
            RETIRED_VALUES: &[(&str, u32)] = &[
                ("S_PLANE", 0x119),
                ("S_STAGE_MODEL", 0x115),
                ("C_HAS_CONTEXT_MAX", 8),
                ("C_HAS_COST", 16),
            ];
        }
        retired { 0x0101, 0x010B }
        added {
            tags {
                /// Read-only trailing overlap bytes previously released/sent in this unit (absent on first window).
                PRIOR_TAIL = 0x0117, since = 2, absent = not_stated;
                /// Optional validated response header (`PAIR`) emitted alongside `VERB_REJECT`.
                RSP_HEADER = 0x0118, since = 2, absent = not_stated;
            }
            consts {
                /// Inline send gate (`POINT_ROUTE`, fail closed) or post-send tap (`POINT_NOTIFY`).
                STAGE_SEND: u64 = 5, since = 2;
                S_WIRE_FORMAT: u32 = 0x11A, since = 2;
                /// `FACT(1)` when this hook already screened the content on an earlier attempt.
                S_RESEND: u32 = 0x11B, since = 2;
                S_DEADLINE_MS: u32 = 0x11C, since = 2;
                /// `FACT(1)` on the unit's final window.
                S_FINAL: u32 = 0x11D, since = 2;
                /// Content grant (`GRANT_RO` or `GRANT_RW`; `REWRITE` under `GRANT_RO` fails closed).
                S_GRANT: u32 = 0x11E, since = 2;
                /// Provisional byte offset in `CONTENT` where the held-back tail begins.
                S_RELEASE_LEN: u32 = 0x11F, since = 2;
                S_PATH: u32 = 0x120, since = 2;
                S_METHOD: u32 = 0x121, since = 2;
                S_MESSAGE_KIND: u32 = 0x122, since = 2;
                S_HEAD_PATH: u32 = 0x123, since = 2;
                GRANT_RO: u64 = 1, since = 2;
                GRANT_RW: u64 = 2, since = 2;
                MESSAGE_TEXT: u64 = 1, since = 2;
                MESSAGE_BINARY: u64 = 2, since = 2;
            }
        }
        /// Synchronous decision opinion (`VERDICT` + payload + `METRIC*`; at `POINT_NOTIFY` only `METRIC` is read).
        sync fn on(&self, h: &Host, point: u32, view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, point, view, out); Err(crate::fail::Fail::unsupported()) }
        /// I/O-capable counterpart to `on` (declare at most one).
        async fn on_io(&self, h: &'static Host, point: u32, view: ChainBytes) -> Result<Reply, Fail> { let _ = (h, point, view); Err(crate::fail::Fail::unsupported()) }

        extras {
            pub const STAGE_SEND_SINCE: u32 = ADDED_CONST_SINCE[0];

            /// Host-side typed proxy for a hook plugin instance.
            #[cfg(feature = "host")]
            pub struct Proxy {
                // Drop order invariant: drop `live` first so `inst` drops the final `Arc` under the close entry guard.
                live: std::sync::Arc<crate::ffi::host::Instance<Marker>>,
                inst: std::sync::Arc<crate::host_side::driver::Instance>,
            }

            #[cfg(feature = "host")]
            impl Proxy {
                /// Bind to a hook instance; returns `None` if `inst` is another kind.
                pub fn bind(inst: std::sync::Arc<crate::host_side::driver::Instance>) -> Option<Self> {
                    let live = inst.live::<Marker>()?;
                    Some(Proxy { inst, live })
                }

                pub fn instance(&self) -> &std::sync::Arc<crate::host_side::driver::Instance> {
                    &self.inst
                }

                pub fn on<'o>(
                    &self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    point: u32,
                    view: &[u8],
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    use crate::types::Bytes;
                    crate::host_side::proxy::sync(&self.inst, crate::host_side::proxy::entry(M_ON), buf, |lease| {
                        pack::on(crate::host_side::proxy::now(), point, Bytes::new(view), |call| {
                            self.live.call(slot::on, call, lease)
                        })
                    })
                }

                pub fn on_io<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                    point: u32,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(&self.inst, drv, proxy::entry(M_ON_IO), req, move |req, lease| {
                        let (bufs, at) = proxy::staged(req);
                        self.live
                            .start(
                                slot::on_io,
                                bufs,
                                |b, cross| pack::on_io(crate::host_side::proxy::now(), point, b.get(at), cross),
                                lease,
                            )
                            .into()
                    })
                }
            }
        }
    }
}
