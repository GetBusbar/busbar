// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hook kind: the `Hook` trait and the `hook` module (IF §8, §10.4), one `kind!` block (W1-A4b).

crate::kind! {
    /// A hook gives an opinion at a decision point. Core owns the decision and applies, clamps or ignores it.
    pub trait Hook: kind = 4, abi = 2 {
        views {
        }
        pods {
        /// One routing candidate as core sees it. Tail = nested: C_MEMBER text, C_PROVIDER text (a config name,
        /// never a plugin), C_TIER text? (the member's configured tier, verbatim), C_TAG* text, C_TAG_PAIR* (the
        /// member's stated capacities, generic named amounts), C_COST_TERM*
        /// (CostTermRec + class text). weight = the operator's configured weight; available_concurrency = free
        /// concurrency permits now, u32::MAX for a member with no cap (1.5.5's unbounded lane) (today's
        /// DecodedCandidate fields, busbar-contract abi/sdk/hook.rs:161-179).
        /// flags = C_HAS_* presence bits: a numeric field whose bit is clear has **no sample** (it is 0 and must
        /// not be read as a value; `fastest` demotes such a member, it does not rank it first). Round 6.
        pub struct CandidateRec {
            pub index: u32,
            pub flags: u32,
            pub latency_ms: u64,
            /// Under C_HAS_BUDGET: the REQUESTS left of the member's lifetime request budget, a count and
            /// not money despite the name (kept: the record is pinned). Clear for a member with no cap.
            pub budget_remaining_micros: i64,
            pub error_rate_ppm: u32,
            pub breaker: u32,
            pub rate_headroom_ppm: u32,
            pub latency_p95_ms: u32,
            pub weight: u32,
            pub available_concurrency: u32,
        }
        /// One budget bucket that applies to this request (today's projection `context.budget[]`). Tail = nested
        /// B_ID text, B_PERIOD text, B_GROUP text?. flags = B_HAS_SPEND? (spend_micros_at_current_rate
        /// present). window_start_s = UTC seconds.
        pub struct BudgetRec {
            pub remaining_micros: i64,
            pub spend_micros_at_current_rate: i64,
            pub window_start_s: u64,
            pub flags: u32,
            pub _r: u32,
        }
        /// One term of the candidate's cost recipe (today's busbar_contract::signal::route_cost Term), built by
        /// core: price_per_unit from the operator's rate card for this member and class (NaN with
        /// COST_UNPRICED when the rate card has no price), expected_units from the plane's EXPECT for this
        /// request or its D_USAGE_CLASS default (§8.6). Tail = class text. A hook multiplies; core prices.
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
            /// view (core-built): FACT/FACT_TEXT signals (generic PJ_* request projection copied from the plane,
            /// plus the S_* keys below), CANDIDATE*, generic CONVERSATION (only if FB_WANTS_CONTENT),
            /// Hook 3.0: the raw client body and the verified identity are not part of the view. FB_WANTS_BODY
            /// and FB_WANTS_IDENTITY were read by no engine file and set by no image; they are removed.
            CANDIDATE = 0x0100;
            C_PROVIDER = 0x0102;
            C_TAG = 0x0103;
            C_COST_TERM = 0x0104;
            BODY = 0x0105;
            /// round 6: the candidate's tier text (nested in CANDIDATE); BUDGET* (BudgetRec + nested B_*), one per
            /// bucket, after the candidates.
            C_TIER = 0x0106;
            BUDGET = 0x0107;
            B_ID = 0x0108;
            B_PERIOD = 0x0109;
            B_GROUP = 0x010A;
            /// answer: VERDICT, then ORDER (u32 LE indices) | RESTRICT* (text) | MESSAGE (text) | REWRITE.
            /// REWRITE body = the generic CONVERSATION JSON shape (protocol-neutral; never the caller's wire protocol).
            /// Core hands it to the plane's `rewrite` (§8.6), which re-encodes it in the client's protocol.
            /// Hook revision 2 (guardrails E2): at S_STAGE = STAGE_SEND or STAGE_OUTPUT the REWRITE body is instead
            /// the content's wire bytes (x-prime), which core sends or releases exactly: no plane call, no
            /// D_REWRITE_KEY check, no re-parse. A REWRITE under S_GRANT = GRANT_RO is a failure (fail closed).
            VERDICT = 0x0110;
            ORDER = 0x0111;
            RESTRICT = 0x0112;
            MESSAGE = 0x0113;
            REWRITE = 0x0114;
            /// describe: the points this hook serves.
            D_POINTS = 0x0180;
            /// Round 12, describe: one routing-strategy word this hook answers at POINT_ROUTE (text,
            /// `[a-z][a-z0-9_-]{0,31}`; at most 8; requires POINT_ROUTE in D_POINTS, else DescribeInvalid).
            /// Replaces today's MARK_WORD_HOOK marks. A member set that names the word as its ordering strategy is
            /// served by this hook, and the view carries the word as FACT_TEXT(S_ROUTING_POLICY) (§12.25).
            D_WORD = 0x0181;
            /// 1.6 growth, nested in CANDIDATE: C_MEMBER (TEXT, the member's name); C_TAG_PAIR* (pair shape, one
            /// generic member attribute: `capacity.<name>` = the amount as decimal text, one per capacity the member
            /// states under a want key its plane declares or a `capacity.<name>=<n>` tag, in name order; core reads
            /// no name). PT2b F5: a context window reaches a hook only this way, never as a record field.
            C_MEMBER = 0x010C;
            C_TAG_PAIR = 0x010D;
            /// 1.6 growth, view: P_FIELD* (pair shape, one plane projection field) and CONTENT (bytes, the
            /// plane's content document of type S_CONTENT_TYPE, only with FB_WANTS_CONTENT).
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
        /// Hook-only signal keys (FACT / FACT_TEXT). The request-shape signals of round 1 that are kind vocabulary
        /// (requested member, total chars, stream) are the generic PJ_* keys now; the turn count, system chars,
        /// declared-definition count and output cap are no core keys (a plane states them as P_FIELD by its own names);
        /// 0x100..=0x106 are retired.
            S_BUDGET_REMAINING_MICROS: u32 = 0x107;
            S_USER_SUBJECT: u32 = 0x108;
            S_ATTEMPT: u32 = 0x109;
            S_PREVIOUS_FAILURE: u32 = 0x10A;
        /// 0x10B (S_RESPONSE_TOKENS_OUT) is retired with hook 2.0 (E.9: named by no image).
        /// S_ROUTING_POLICY (FACT_TEXT, round 12): the strategy word the member set named, when core resolved
        /// the member set's strategy to this instance by D_WORD (§12.25); absent otherwise.
            S_OUTCOME: u32 = 0x10C;
            S_STATUS: u32 = 0x10D;
            S_ROUTING_POLICY: u32 = 0x10E;
        /// round 6 (FACT_TEXT): the request's member set (operator name), its ingress protocol (the plane's protocol
        /// text, e.g. "alpha"), and the calling API key's id and name (operator vocabulary; absent for
        /// unkeyed callers). S_REMAINING_CANDIDATES (FACT): candidates left after this attempt.
            S_SET: u32 = 0x10F;
            S_INGRESS_PROTOCOL: u32 = 0x110;
            S_KEY_ID: u32 = 0x111;
            S_KEY_NAME: u32 = 0x112;
            S_REMAINING_CANDIDATES: u32 = 0x113;
        /// Round 17 (today's StageView fields, contract abi/hook/mod.rs:700-719). S_STAGE (FACT): which
        /// operator stage fired the POINT_NOTIFY tap, one of STAGE_*; **present exactly on a stage tap** (today's
        /// candidate/routing/response taps) and absent on a request-stage call, so its presence is today's
        /// "this view has a `stage` object". The attempt's member at a stage tap is S_STAGE_MEMBER.
            S_STAGE: u32 = 0x114;
            STAGE_CANDIDATE: u64 = 1;
            STAGE_ROUTING: u64 = 2;
            STAGE_RESPONSE: u64 = 3;
        /// OUTPUT-GATE: S_STAGE on a POINT_ROUTE decide call that screens what the upstream answered (an
        /// output gate, `phase: [output]`), the one decide call that states S_STAGE. CONTENT and
        /// S_CONTENT_TYPE then carry the plane's output document (D_OUTPUT_CONTENT_TYPE, granted only under
        /// `prompt: ro`); core honours VERB_REJECT and VERB_ABSTAIN only.
        /// Hook revision 2 (guardrails E2, E6): an output gate or tap screens the held caller-bound wire bytes
        /// (CONTENT of type S_CONTENT_TYPE, one window or one whole message) with PRIOR_TAIL and the revision-2
        /// facts, and a gate may answer REWRITE (wire bytes) under GRANT_RW.
            STAGE_OUTPUT: u64 = 4;
        /// CandidateRec.flags presence bits (today's CANDIDATE_HAS_* in busbar-contract abi/hook/mod.rs:446-450,
        /// plus the three optional fields the projection already omits when unknown).
            C_HAS_LATENCY: u32 = 1;
            C_HAS_BUDGET: u32 = 2;
            C_HAS_RATE_HEADROOM: u32 = 4;
        /// 8 (C_HAS_CONTEXT_MAX) and 16 (C_HAS_COST) are retired with their record fields (PT2b F5,
        /// RETIRED_VALUES): core holds no window and no per-token price of a member.
        /// The three opt-in candidate signals (DES-NATIVE-HOOKS-PARITY §E, #459): set only for a call whose hook
        /// declared the signal, and only when a sample exists. C_HAS_ERROR_RATE: error_rate_ppm holds the
        /// breaker's recent error rate (`candidate_error_rate`, owner UD-07). C_HAS_BREAKER: breaker holds one of
        /// BREAKER_* (`candidate_breaker_state`). C_HAS_LATENCY_P95: latency_p95_ms holds the p95 latency in whole
        /// milliseconds, rounded up, saturating at u32::MAX (`candidate_latency_p95_ms`).
            C_HAS_ERROR_RATE: u32 = 32;
            C_HAS_BREAKER: u32 = 64;
            C_HAS_LATENCY_P95: u32 = 128;
        /// CandidateRec.breaker, under C_HAS_BREAKER.
            BREAKER_CLOSED: u32 = 1;
            BREAKER_OPEN: u32 = 2;
            BREAKER_HALF_OPEN: u32 = 3;
        /// BudgetRec.flags.
            B_HAS_SPEND: u32 = 1;
        /// The hook asks to be lent the plane's content document (CONTENT, of type S_CONTENT_TYPE), when the
        /// operator grants it. Bit 1, formerly FB_WANTS_PROMPT: a rename moves no number (PT2b F5).
            FB_WANTS_CONTENT: u64 = 1;
        /// Fact bits 2 (FB_WANTS_BODY) and 4 (FB_WANTS_IDENTITY) are retired with hook 2.0.
            FB_RETIRED: u64 = 2 | 4;
        /// The conversation vocabulary this version of the hook contract uses (in the hook fingerprint).
            USES_CONVERSATION: u64 = crate::vocab::conversation1::FP;
        /// CostTermRec.flags.
            COST_UNPRICED: u32 = 1;
            M_ON: u64 = 1 << 0;
            M_ON_IO: u64 = 1 << 1;
        /// 1.6 growth, view keys (FACT_TEXT): the content type of the view's CONTENT, the attempt's member at a
        /// stage tap, and the member group the request walks. A hook reads content by its type, never by the
        /// plane it came from.
            S_CONTENT_TYPE: u32 = 0x116;
            S_STAGE_MEMBER: u32 = 0x117;
            S_GROUP: u32 = 0x118;
        /// Signal keys this kind once named and never will again (D9): 0x119 was the plane's root term,
        /// withdrawn before it shipped (a hook knows no plane).
        /// PT2b F5: the CandidateRec presence bits 8 and 16 left with context_max and cost_per_mtok_micros.
            RETIRED_VALUES: &[(&str, u32)] = &[
                ("S_PLANE", 0x119),
                ("S_STAGE_MODEL", 0x115),
                ("C_HAS_CONTEXT_MAX", 8),
                ("C_HAS_COST", 16),
            ];
        }
        // 0x0101 (the old candidate member tag; the member is C_MEMBER now) and 0x010B (the old budget member-set
        // tag) left with E01 phase 2 (D9).
        retired { 0x0101, 0x010B }
        // Hook revision 2 (packaged guardrails, DESIGN v12 section 3 E2; owner ruling 1 Dec: in the rev-4 lock): the
        // send stage and the send/output facts, routine ADDED items hashed into ADDITIONS_FP, never FP, so images
        // built at revision 1 keep loading, are never sent PRIOR_TAIL or a revision-2 fact, and are never bound at
        // STAGE_SEND or as a send/output tap (core binds those only to an image at STAGE_SEND_SINCE or later).
        // The keys skip 0x115 and 0x119 (RETIRED_VALUES); there is no plane fact: a hook reads the format.
        added {
            tags {
                /// Hook revision 2, view (bytes, read-only): the last `output_overlap_bytes` core already released
                /// in this unit (output) or sent (send), as x-prime went out, across windows and forced cuts. Lent
                /// under the same grant and content-read amendment as CONTENT; absent on the unit's first window.
                PRIOR_TAIL = 0x0117, since = 2, absent = not_stated;
            }
            consts {
                /// Hook revision 2, an S_STAGE value: the send point. A POINT_ROUTE call with S_STAGE = STAGE_SEND is a
                /// send gate (inline, fail closed); a POINT_NOTIFY call with it is a send tap (a copy, after the send).
                /// CONTENT is the upstream-bound wire bytes of one exchange body, whole message or channel write, of
                /// type S_CONTENT_TYPE. The answer's REWRITE body is wire bytes, sent exactly (no plane call).
                STAGE_SEND: u64 = 5, since = 2;
                /// Hook revision 2, FACT_TEXT: the content's wire format word when core knows it (send: the
                /// member's protocol; output: the plane's ingress label). The SDK, never core, maps it to a format.
                S_WIRE_FORMAT: u32 = 0x11A, since = 2;
                /// Hook revision 2, FACT 1: this same hook already screened this content on an earlier attempt (send,
                /// first exchange only). A finding is then not counted again.
                S_RESEND: u32 = 0x11B, since = 2;
                /// Hook revision 2, FACT: the milliseconds left before this call's deadline.
                S_DEADLINE_MS: u32 = 0x11C, since = 2;
                /// Hook revision 2, FACT 1: this window ends the unit (core saw its End). Absent on any other window.
                S_FINAL: u32 = 0x11D, since = 2;
                /// Hook revision 2, FACT: the content grant of this call, GRANT_RO or GRANT_RW. A REWRITE from a
                /// GRANT_RO call is a failure (the gate fails closed).
                S_GRANT: u32 = 0x11E, since = 2;
                /// Hook revision 2, FACT (output gates): the byte offset in CONTENT where the held-back tail begins.
                /// Informational; provisional for every gate but the chain's last.
                S_RELEASE_LEN: u32 = 0x11F, since = 2;
                /// Hook revision 2, FACT_TEXT: the request path with the query removed (send: relative to the
                /// member's base URL), and the request method.
                S_PATH: u32 = 0x120, since = 2;
                S_METHOD: u32 = 0x121, since = 2;
                /// Hook revision 2, FACT (messages): MESSAGE_TEXT or MESSAGE_BINARY.
                S_MESSAGE_KIND: u32 = 0x122, since = 2;
                /// Hook revision 2, FACT_TEXT (messages and channel writes): the head path of the held exchange or
                /// channel the message rides, query removed.
                S_HEAD_PATH: u32 = 0x123, since = 2;
                /// S_GRANT values.
                GRANT_RO: u64 = 1, since = 2;
                GRANT_RW: u64 = 2, since = 2;
                /// S_MESSAGE_KIND values.
                MESSAGE_TEXT: u64 = 1, since = 2;
                MESSAGE_BINARY: u64 = 2, since = 2;
            }
        }
        /// In-process opinion. Answer: VERDICT + its data, plus METRIC* (generic, any point). At POINT_NOTIFY
        /// only METRIC is read. Core clamps reject_status to 400..=499 (else 403), drops out-of-range ORDER
        /// indices, and treats MESSAGE as operator text: audited, and shown to the client only as §12.15 says.
        sync fn on(&self, h: &Host, point: u32, view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, point, view, out); Err(crate::fail::Fail::unsupported()) }
        /// The same, when the opinion needs I/O (an I/O hook). Off the hot path. Declare exactly one of on / on_io.
        async fn on_io(&self, h: &'static Host, point: u32, view: ChainBytes) -> Result<Reply, Fail> { let _ = (h, point, view); Err(crate::fail::Fail::unsupported()) }

        extras {
            /// The hook revision that introduced STAGE_SEND and the send/output facts (its `since`, the first ADDED
            /// constant): core binds a send or output gate or tap only to an image built at it or later (the
            /// loader judges it by the image's `Additions::revision`); an older image is refused at bind.
            pub const STAGE_SEND_SINCE: u32 = ADDED_CONST_SINCE[0];

            /// The host side of the hook kind: a typed face over busbar-ffi's `Instance` (IF §10.4).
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
                /// Bind. Done by the loader only, after admit; None when `inst` is not a hook instance.
                pub fn bind(inst: std::sync::Arc<crate::host_side::driver::Instance>) -> Option<Self> {
                    let live = inst.live::<Marker>()?;
                    Some(Proxy { inst, live })
                }

                pub fn instance(&self) -> &std::sync::Arc<crate::host_side::driver::Instance> {
                    &self.inst
                }

                /// `on`: the thread's sync buffer or the caller's, inside the watchdog word; never allocates.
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
