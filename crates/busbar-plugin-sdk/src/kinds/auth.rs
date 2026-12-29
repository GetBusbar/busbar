// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Auth plugin kind (`Auth` trait, `auth` module, wire records, and host proxy).

crate::kind! {
    /// Verifies inbound credentials and produces outbound credentials; core owns verdict/credential caches and login state.
    pub trait Auth: kind = 3, abi = 3 {
        views {
        /// Inbound request for verification (lowercase headers; `authority` from `:authority` or `Host`; `body` empty unless `FB_NEEDS_BODY`).
        pub struct AuthReq<'a> {
            pub flags: u32,
            pub _r: u32,
            pub method: crate::types::Str<'a>,
            pub path: crate::types::Str<'a>,
            pub query: crate::types::Str<'a>,
            pub authority: crate::types::Str<'a>,
            pub headers: crate::types::Slice<'a, crate::types::Pair<'a>>,
            pub peer: crate::types::Str<'a>,
            pub tls_peer_cert: crate::types::Bytes<'a>,
            pub body: crate::types::Bytes<'a>,
            pub issued: crate::types::Bytes<'a>,
            pub now_s: u64,
        }
        }
        pods {
        /// Replay claim key (`<= 256B` tail; `ttl_s` clamped `1..=86_400`); suppresses verdict caching.
        pub struct ReplayRec {
            pub ttl_s: u64,
        }
        /// `D_ISSUED_SHAPE`: credential id/secret lengths plus three nested `TEXT` records (id prefix, id alphabet, secret alphabet).
        pub struct IssuedShapeRec {
            pub id_len: u32,
            pub secret_len: u32,
        }
        /// `D_CARRIER` header (`place` = `CF_*`, `flags` = `CF_PROOF?`).
        pub struct CarrierRec {
            pub place: u32,
            pub flags: u32,
        }
        /// `D_SERVE_PUBLIC` header (`methods` = route method mask, `flags` = `SP_WELL_KNOWN?`).
        pub struct ServePublicRec {
            pub methods: u32,
            pub flags: u32,
        }
        /// `FR_HEAD` header for `frame` (`FRAME_LAST` marks orderly stream end with empty payload).
        pub struct FrameRec {
            pub flags: u32,
            pub _r: u32,
        }
        }
        tags {
            /// Header name to strip from verified requests (`0x0100..=0x0102` retired).
            STRIP = 0x0103;
            /// Login `BEGIN` redirect URL and opaque core-stored state blob.
            REDIRECT = 0x0104;
            STATE = 0x0105;
            /// Outbound credential headers, query params, and refreshed caller grant blob.
            SET_HEADER = 0x0106;
            SET_QUERY = 0x0107;
            GRANT_UPDATE = 0x0109;
            /// Stored caller-connection grant from `LOGIN_COMPLETE` with `L_CONNECT` (never exposed to planes).
            GRANT = 0x010A;
            /// Atomic replay-protection claim (`ReplayRec` + key); duplicate claim refuses with `R_REPLAYED`.
            REPLAY = 0x010B;
            /// Responder-only (`D_RESPONDER`) response headers (max 16 / 8 KiB, forbidden framing/auth headers rejected) and optional 2xx short-circuit status.
            RSP_FIELD = 0x010C;
            RSP_STATUS = 0x010D;
            /// Initial per-attempt opaque frame-chain state (`1..=1024B`) required from `STYLE_FRAME` outbound calls; wiped with the attempt.
            CHAIN_SEED = 0x010E;
            /// Final record of `open` pinning the discovered browser-redirect origin (`https`, or `http` on loopback, no userinfo; max `AUTHORIZATION_ENDPOINT_MAX`).
            AUTHORIZATION_ENDPOINT = 0x010F;
            /// Core-issued credential id lookup request (at most once per request under `D_ISSUED_KIND`).
            ISSUED_WANTED = 0x0108;
            /// `verify_io` / `serve` request records.
            Q_METHOD = 0x0110;
            Q_PATH = 0x0111;
            Q_QUERY = 0x0112;
            Q_PEER = 0x0113;
            Q_TLS_CERT = 0x0114;
            Q_BODY = 0x0115;
            Q_ISSUED = 0x0116;
            Q_AUTHORITY = 0x0117;
            /// Matched `provisioning.clients` entry name for `serve`.
            Q_CLIENT = 0x0118;
            /// `serve` response records (`SV_STATUS` `U32Rec` 200..=599, headers, optional body).
            SV_STATUS = 0x0140;
            SV_HEADER = 0x0141;
            SV_BODY = 0x0142;
            /// `frame` answer: wrapped message (`<= payload + 4 KiB`) and next opaque chain state (`1..=1024B`).
            FR_OUT = 0x0143;
            FR_CHAIN_NEXT = 0x0144;
            L_RETURN_TO = 0x0120;
            L_REDIRECT_URI = 0x0121;
            L_STATE_KEY = 0x0122;
            L_CALLBACK_QUERY = 0x0123;
            L_STATE = 0x0124;
            L_USERNAME = 0x0125;
            L_PASSWORD = 0x0126;
            /// Caller-connection login target upstream and requested scope.
            L_CONNECT = 0x0127;
            L_SCOPE = 0x0128;
            /// Core-minted login nonce (`BEGIN` and `COMPLETE`).
            L_NONCE = 0x012A;
            /// `outbound` inputs (method, URL, optional body SHA-256, `FB_PASSTHROUGH` caller cred, `STYLE_SCOPE` scope, `STYLE_CALLER` grant).
            O_METHOD = 0x0130;
            O_URL = 0x0131;
            O_BODY_SHA256 = 0x0132;
            O_CALLER_CRED = 0x0133;
            O_SCOPE = 0x0134;
            O_CALLER_GRANT = 0x0135;
            /// `frame` request records (`FR_HEAD`, `FR_CHAIN`, `FR_PAYLOAD`, plus `FACT(F_NOW_S)`).
            FR_PAYLOAD = 0x0136;
            FR_CHAIN = 0x0137;
            FR_HEAD = 0x0138;
            /// Core-issued credential kind and its required `IssuedShapeRec` + 3 `TEXT` records.
            D_ISSUED_KIND = 0x0181;
            D_ISSUED_SHAPE = 0x0183;
            /// Outbound style name and optional `STYLE_*` capability bitmask (`MaskRec` + style word).
            D_OUTBOUND_STYLE = 0x0182;
            D_STYLE_FLAGS = 0x0184;
            /// Maximum body bytes covered by verification (`U64Rec`, valid only with `FB_NEEDS_BODY`).
            D_BODY_MAX = 0x0185;
            /// `WWW-Authenticate` 401 template (`1..=256B`, only `{public_url}` and `{mount}` substitutions allowed).
            D_CHALLENGE = 0x0186;
            /// Declared credential carrier (`CarrierRec` + `DC_FIELD`, optional `DC_SCHEME`, max 16); core strips all declared carriers upstream.
            D_CARRIER = 0x0187;
            DC_FIELD = 0x0188;
            DC_SCHEME = 0x0189;
            /// Unauthenticated public route served via `serve` (`ServePublicRec` + path pattern, max 16).
            D_SERVE_PUBLIC = 0x018A;
            /// Per-style JSON Schema for outbound binding settings (nested style word + schema).
            D_STYLE_SCHEMA = 0x018B;
            /// Opt a style into dry-run credential validation during `busbar --validate`.
            D_JUDGE_CREDENTIAL = 0x018C;
            /// Mark image as pre-verifier responder (`MaskRec` method mask for `RSP_STATUS`; forbids `D_CARRIER`).
            D_RESPONDER = 0x018D;
            /// Record-form verify inputs (`V_METHOD`, `V_URL`, and declared carrier `V_FIELD*`).
            V_METHOD = 0x0119;
            V_URL = 0x011A;
            V_FIELD = 0x011B;
        }
        consts {
            REQUIRED: u64 = 0;
            /// Trailing kind-specific facts permitted in an auth `open` answer.
            START_FACTS: &[u16] = &[tag::AUTHORIZATION_ENDPOINT];
            LOGIN_BEGIN: u32 = 1;
            LOGIN_COMPLETE: u32 = 2;
            LOGIN_CREDENTIAL: u32 = 3;
            REQ_ISSUED_LOOKED_UP: u32 = 1;
            AUTHORIZATION_ENDPOINT_MAX: u32 = 2048;
            /// Auth refusal codes (mapped to generic codes by core before rendering).
            NOT_MINE: u32 = 0x100;
            BAD_CREDENTIAL: u32 = 0x101;
            EXPIRED: u32 = 0x102;
            SECURITY_CHECK: u32 = 0x103;
            /// Unknown key id: triggers at most one rate-limited single-flight `refresh` then one retry.
            KEYS_STALE: u32 = 0x104;
            F_CACHE_S: u32 = 0x100;
            F_EXPIRES_AT_S: u32 = 0x101;
            F_NEXT_REFRESH_S: u32 = 0x102;
            F_NOW_S: u32 = 0x103;
            /// Core's refresh-ahead validity margin in seconds for held outbound credentials.
            F_MIN_VALID_S: u32 = 0x104;
            FB_NEEDS_BODY: u64 = 1;
            FB_NEEDS_BODY_HASH: u64 = 2;
            FB_OPERATOR: u64 = 4;
            /// Style can emit a core-lent verified caller credential (`O_CALLER_CRED`).
            FB_PASSTHROUGH: u64 = 8;
            /// `D_STYLE_FLAGS` capability bits (`STYLE_FRAME` requires `STYLE_PER_REQUEST` + `M_FRAME`, forbids `STYLE_CALLER`).
            STYLE_SCOPE: u64 = 1;
            STYLE_CALLER: u64 = 2;
            STYLE_PER_REQUEST: u64 = 4;
            STYLE_FRAME: u64 = 8;
            FB_LOGIN_REDIRECT: u64 = 16;
            FB_LOGIN_CREDENTIAL: u64 = 32;
            /// Image serves `/provision/<instance>/*` and may issue `DIRECTORY` needs.
            FB_PROVISION: u64 = 64;
            USES_IDENTITY: u64 = crate::vocab::identity1::FP;
            M_VERIFY: u64 = 1 << 0;
            M_LOGIN: u64 = 1 << 1;
            M_OUTBOUND: u64 = 1 << 2;
            M_REFRESH: u64 = 1 << 3;
            M_SERVE: u64 = 1 << 4;
            M_FRAME: u64 = 1 << 5;
            M_VERIFY_IO: u64 = 1 << 6;
            FRAME_LAST: u32 = 1;
            /// Verdict facts: bound audience (`<= 512B`), sender-constrained proof verified, and live-until epoch seconds.
            VF_AUDIENCE: u32 = 0x105;
            VF_BOUND: u32 = 0x106;
            VF_LIVE_UNTIL: u32 = 0x107;
            CF_HEADER: u32 = 1;
            CF_QUERY: u32 = 2;
            CF_COOKIE: u32 = 3;
            CF_PROOF: u32 = 1;
            SP_WELL_KNOWN: u32 = 1;
        }
        retired { 0x0100, 0x0101, 0x0102, 0x0129, 0x012B, 0x0180 }
        added {
            tags {
                /// Member challenge (`1..=L_CHALLENGE_MAX`) passed to `LOGIN_BEGIN` for `STYLE_CHALLENGE` connect flows.
                L_CHALLENGE = 0x012C, since = 2, absent = not_stated;
                /// Caller's existing opaque grant passed to `LOGIN_BEGIN` for `STYLE_CHALLENGE` step-up flows.
                L_PRIOR_GRANT = 0x012D, since = 2, absent = not_stated;
                /// Upstream HTTP status code (`U32Rec`) passed to `LOGIN_BEGIN` alongside `L_CHALLENGE`.
                L_CHALLENGE_STATUS = 0x012E, since = 2, absent = not_stated;
                /// Upstream challenge response header (`PAIR(name, value)`, up to 8192B) passed to `outbound` retry.
                O_CHALLENGE = 0x0139, since = 2, absent = not_stated;
                /// Upstream HTTP challenge status (`U32Rec`) passed to `outbound` retry.
                O_CHALLENGE_STATUS = 0x013A, since = 2, absent = not_stated;
                /// Structured challenge refusal status (`U32Rec`: `400..=499` or `503`) returned from `verify`/`verify_io`/`settle`.
                CHALLENGE_STATUS = 0x0145, since = 2, absent = not_stated;
                /// Validated response header (`PAIR`, value <= 8192B) returned with `CHALLENGE_STATUS`.
                CHALLENGE_FIELD = 0x0146, since = 2, absent = not_stated;
                /// Optional response body (`<= CHALLENGE_BODY_MAX`) returned with `CHALLENGE_STATUS`.
                CHALLENGE_BODY = 0x0147, since = 2, absent = not_stated;
                /// Optional opaque settlement context (`<= SETTLE_CTX_MAX`) emitted on `verify`/`verify_io` OK and returned via `S_CONTEXT`.
                SETTLE_CTX = 0x0148, since = 2, absent = not_stated;
                /// Post-response settlement request status (`U32Rec` `100..=599`) sent on slot `verify_io` when `FB_SETTLE` is declared.
                S_STATUS = 0x0149, since = 2, absent = not_stated;
                /// Opaque settlement context bytes handed back to post-response settlement (`FB_SETTLE`).
                S_CONTEXT = 0x014A, since = 2, absent = not_stated;
                /// Upstream/response header pair (`PAIR`) passed to post-response settlement (`FB_SETTLE`).
                S_FIELD = 0x014B, since = 2, absent = not_stated;
                /// Validated response header (`PAIR`) emitted by post-response settlement (`FB_SETTLE`) onto the client response.
                SETTLE_FIELD = 0x014C, since = 2, absent = not_stated;
                /// Describe item (`U32Rec`): upstream HTTP challenge status (`400..=499` or `503`) handled by an outbound style.
                D_CHALLENGE_STATUS = 0x018E, since = 2, absent = not_stated;
            }
            consts {
                /// `D_STYLE_FLAGS`: defer caller connect until the member returns a challenge (requires `STYLE_CALLER`).
                STYLE_CHALLENGE: u64 = 16, since = 2;
                /// `D_STYLE_FLAGS`: intercept declared upstream challenge statuses (e.g. 402/401) and retry once via `outbound`.
                STYLE_OUTBOUND_CHALLENGE: u64 = 32, since = 2;
                /// `D_FACTS`: opt into post-response settlement callback over `M_VERIFY_IO` (requires `M_VERIFY_IO`).
                FB_SETTLE: u64 = 128, since = 2;
            }
        }
        /// Pure hot-path credential verification; missing core-issued lookups must run constant-time dummy verification before returning `BAD_CREDENTIAL`.
        sync fn verify(&self, h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, req, out); Err(crate::fail::Fail::unsupported()) }
        /// Interactive login (`LOGIN_BEGIN`, `LOGIN_COMPLETE`, or `LOGIN_CREDENTIAL`); returns `REDIRECT+STATE`, `ID_*`, or `GRANT`.
        async fn login(&self, h: &'static Host, step: u32, input: ChainBytes) -> Result<Reply, Fail> { let _ = (h, step, input); Err(crate::fail::Fail::unsupported()) }
        /// Produce outbound request credentials (`SET_HEADER*`/`SET_QUERY*`/`GRANT_UPDATE?`/`F_CACHE_S`); one mint per call, no internal caching/retries.
        async fn outbound(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> { let _ = (h, req); Err(crate::fail::Fail::unsupported()) }
        /// Refresh cached keys or directory metadata on schedule (`F_NEXT_REFRESH_S`) or after `KEYS_STALE`.
        async fn refresh(&self, h: &'static Host) -> Result<Reply, Fail> { let _ = h; Err(crate::fail::Fail::unsupported()) }
        /// Serve authenticated provisioning or `D_SERVE_PUBLIC` HTTP requests (`SV_STATUS`, `SV_HEADER*`, `SV_BODY?`).
        async fn serve(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> { let _ = (h, req); Err(crate::fail::Fail::unsupported()) }
        /// Wrap one message on a held stream (`STYLE_FRAME`), returning `FR_OUT` and the next opaque `FR_CHAIN_NEXT`.
        async fn frame(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> { let _ = (h, req); Err(crate::fail::Fail::unsupported()) }
        /// I/O-capable counterpart to `verify` (declare at most one; `verify` takes precedence if both exist).
        async fn verify_io(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> { let _ = (h, req); Err(crate::fail::Fail::unsupported()) }

        extras {
            pub const STYLE_CHALLENGE_SINCE: u32 = ADDED_CONST_SINCE[0];
            pub const STYLE_OUTBOUND_CHALLENGE_SINCE: u32 = ADDED_CONST_SINCE[1];
            pub const FB_SETTLE_SINCE: u32 = ADDED_CONST_SINCE[2];
            pub const L_CHALLENGE_MAX: usize = 8192;
            pub const CHALLENGE_MAX: usize = 8192;
            pub const CHALLENGE_FIELDS_MAX: usize = 16;
            pub const CHALLENGE_BYTES_MAX: usize = 16 << 10;
            pub const CHALLENGE_BODY_MAX: usize = 16 << 10;
            pub const SETTLE_CTX_MAX: usize = 8192;

            /// Validate a `D_CHALLENGE` template (`1..=CHALLENGE_MAX` bytes of printable ASCII, as it goes out in a header value;
            /// only `{public_url}` and `{mount}` placeholders allowed).
            pub fn challenge_ok(text: &str) -> bool {
                if !(1..=CHALLENGE_MAX).contains(&text.len()) || !text.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                    return false;
                }
                let mut rest = text;
                while let Some(open) = rest.find(['{', '}']) {
                    let tail = &rest[open..];
                    let word = if tail.starts_with("{public_url}") {
                        "{public_url}"
                    } else if tail.starts_with("{mount}") {
                        "{mount}"
                    } else {
                        return false;
                    };
                    rest = &tail[word.len()..];
                }
                true
            }

            /// Host-side typed proxy for an auth plugin instance.
            #[cfg(feature = "host")]
            pub struct Proxy {
                // Drop order invariant: drop `live` first so `inst` drops the final `Arc` under the close entry guard.
                live: std::sync::Arc<crate::ffi::host::Instance<Marker>>,
                inst: std::sync::Arc<crate::host_side::driver::Instance>,
            }

            #[cfg(feature = "host")]
            impl Proxy {
                /// Bind to an auth instance; returns `None` if `inst` is another kind.
                pub fn bind(inst: std::sync::Arc<crate::host_side::driver::Instance>) -> Option<Self> {
                    let live = inst.live::<Marker>()?;
                    Some(Proxy { inst, live })
                }

                pub fn instance(&self) -> &std::sync::Arc<crate::host_side::driver::Instance> {
                    &self.inst
                }

                pub fn verify<'o>(
                    &self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    req: &AuthReq<'_>,
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    crate::host_side::proxy::sync(&self.inst, crate::host_side::proxy::entry(M_VERIFY), buf, |lease| {
                        pack::verify(crate::host_side::proxy::now(), req, |call| self.live.call(slot::verify, call, lease))
                    })
                }

                pub fn login<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                    step: u32,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(&self.inst, drv, proxy::entry(M_LOGIN), req, move |req, lease| {
                        let _ = req;
                        let (bufs, at) = proxy::staged(req);
                        self.live
                            .start(slot::login, bufs, |b, cross| pack::login(crate::host_side::proxy::now(), step, b.get(at), cross), lease)
                            .into()
                    })
                }

                pub fn outbound<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(&self.inst, drv, proxy::entry(M_OUTBOUND), req, |req, lease| {
                        let _ = req;
                        let (bufs, at) = proxy::staged(req);
                        self.live
                            .start(slot::outbound, bufs, |b, cross| pack::outbound(crate::host_side::proxy::now(), b.get(at), cross), lease)
                            .into()
                    })
                }

                pub fn refresh<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(&self.inst, drv, proxy::entry(M_REFRESH), req, |req, lease| {
                        let _ = req;
                        self.live.start(slot::refresh, crate::ffi::host::ChainBufs::new(), |_, cross| pack::refresh(crate::host_side::proxy::now(), cross), lease).into()
                    })
                }

                pub fn serve<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(&self.inst, drv, proxy::entry(M_SERVE), req, |req, lease| {
                        let _ = req;
                        let (bufs, at) = proxy::staged(req);
                        self.live
                            .start(slot::serve, bufs, |b, cross| pack::serve(crate::host_side::proxy::now(), b.get(at), cross), lease)
                            .into()
                    })
                }

                pub fn frame<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(&self.inst, drv, proxy::entry(M_FRAME), req, |req, lease| {
                        let _ = req;
                        let (bufs, at) = proxy::staged(req);
                        self.live
                            .start(slot::frame, bufs, |b, cross| pack::frame(crate::host_side::proxy::now(), b.get(at), cross), lease)
                            .into()
                    })
                }

                pub fn verify_io<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(&self.inst, drv, proxy::entry(M_VERIFY_IO), req, |req, lease| {
                        let _ = req;
                        let (bufs, at) = proxy::staged(req);
                        self.live
                            .start(slot::verify_io, bufs, |b, cross| pack::verify_io(crate::host_side::proxy::now(), b.get(at), cross), lease)
                            .into()
                    })
                }

            }
        }
    }
}

impl crate::call::Parts for auth::AuthReq<'_> {
    const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
}
