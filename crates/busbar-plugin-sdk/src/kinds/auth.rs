// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth kind: the `Auth` trait and the `auth` module (IF §8, §10.4), one `kind!` block (W1-A4b).

crate::kind! {
    /// An auth plugin checks credentials and produces credentials. It reports identities and facts.
    /// Core owns sessions, login state custody, verdict caching (§12.28), credential caching with its single-flight,
    /// refresh-ahead and failure window (§12.2), attribution and policy. Round 23: a plugin keeps no cache of
    /// verdicts or minted credentials, no mint scheduler and no backoff of its own.
    pub trait Auth: kind = 3, abi = 3 {
        views {
        /// One inbound request. Header names are lowercase. body is empty unless FB_NEEDS_BODY.
        /// issued = the core-issued credential core looked up after this plugin answered ISSUED_WANTED (empty
        /// on the first call, and empty when the id is unknown; flags has REQ_ISSUED_LOOKED_UP after a lookup).
        /// authority = the request's authority as the client sent it: the HTTP/2-3 `:authority`
        /// pseudo-header, else the HTTP/1.1 `Host` line (never in `headers` on h2, which carries no `host`);
        /// signing schemes that cover `host` sign this value.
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
        /// A replay claim (verify / verify_io answer). Tail = the claim key (≤ 256 bytes, e.g.
        /// `<style>/<ts>/<id>`). ttl_s = how long a replay must be refused (clamped 1..=86_400).
        pub struct ReplayRec {
            pub ttl_s: u64,
        }
        /// Round 12, describe (D_ISSUED_SHAPE): the shape of the credential core mints for this plugin's
        /// D_ISSUED_KIND (today's MARK_WORD_ISSUED_* marks, busbar-contract auth_calls.rs `IssuedShape`).
        /// id_len = the public id's total length in characters, prefix included; secret_len = the secret's
        /// length. Tail = exactly three nested TEXT records, in order: id prefix (may be empty), id alphabet
        /// (the symbols after the prefix), secret alphabet. Core draws every symbol from `busbar_crypto`
        /// randomness with equal weight and names no format of its own.
        pub struct IssuedShapeRec {
            pub id_len: u32,
            pub secret_len: u32,
        }
        /// 1.6 growth, D_CARRIER head: place = CF_HEADER | CF_QUERY | CF_COOKIE; flags = CF_PROOF?.
        pub struct CarrierRec {
            pub place: u32,
            pub flags: u32,
        }
        /// 1.6 growth, D_SERVE_PUBLIC head: methods = the route vocabulary's method bits; flags = SP_WELL_KNOWN?.
        pub struct ServePublicRec {
            pub methods: u32,
            pub flags: u32,
        }
        /// 1.6 growth (A1), FR_HEAD of a `frame` request: flags = FRAME_LAST? (this is the stream's orderly end:
        /// the payload is empty and the answer is the style's terminator).
        pub struct FrameRec {
            pub flags: u32,
            pub _r: u32,
        }
        }
        tags {
            /// answers: generic ID_SUBJECT, ID_GROUP*, ID_CLAIM* (records.rs; first and contiguous), then STRIP*
            /// (text header name) and FACT*. 0x0100..=0x0102 are retired (round 1's kind-local identity tags).
            STRIP = 0x0103;
            /// login answers: REDIRECT (url text) + STATE (blob core stores), or ID_*...
            REDIRECT = 0x0104;
            STATE = 0x0105;
            /// outbound answers: SET_HEADER* / SET_QUERY* (pair shape), GRANT_UPDATE? (the refreshed caller grant
            /// blob; core stores it in place of the one it passed as O_CALLER_GRANT, §12.12).
            SET_HEADER = 0x0106;
            SET_QUERY = 0x0107;
            GRANT_UPDATE = 0x0109;
            /// login COMPLETE answer for a caller connection (L_CONNECT set): GRANT (blob core keeps as that caller's
            /// grant for the upstream; e.g. access + refresh token). Never shown to any plane.
            GRANT = 0x010A;
            /// verify / verify_io answer, with an identity: REPLAY (ReplayRec + key). Core claims the key once,
            /// atomically, in this instance's namespace before admitting the request; a lost claim refuses the
            /// request R_REPLAYED. An answer carrying REPLAY is never verdict-cached.
            REPLAY = 0x010B;
            /// 1.6 growth (A4), verify answer of a responder image (D_RESPONDER) only: RSP_FIELD* (pair shape: one
            /// response field core writes onto the answer of this request; lowercase token name, value without
            /// CR/LF/NUL; at most 16 fields and 8 KiB; never a pseudo-header, `content-length`,
            /// `transfer-encoding`, `connection`, `keep-alive`, `upgrade`, `te`, `trailer`, `proxy-*`, `host`,
            /// `set-cookie`, `www-authenticate`, `retry-after` or `content-type`), then RSP_STATUS? (Pod U32Rec,
            /// 200..=299; only on a head whose method is in the image's D_RESPONDER mask): core answers that status
            /// with an empty body and calls no verifier. A responder answers OK with these or REFUSED NOT_MINE.
            /// Any ID_*, STRIP, FACT, REPLAY or ISSUED_WANTED from a responder, or an RSP_* from any other image,
            /// is a FAULT.
            RSP_FIELD = 0x010C;
            RSP_STATUS = 0x010D;
            /// 1.6 growth (A1), outbound answer of a STYLE_FRAME style only (required there; a FAULT from any other
            /// style): CHAIN_SEED (bytes, 1..=1024), the first state of the held stream's message chain (request signing: the
            /// head signature). The state is opaque to core and may carry a style's session material. Core keeps it
            /// for this one far-end attempt only, never caches or shares it (the style is STYLE_PER_REQUEST), wipes
            /// it with the attempt, and a failover attempt re-seeds from its own `outbound`.
            CHAIN_SEED = 0x010E;
            /// INTERFACE-MOVE row 26, the `open` answer only: AUTHORIZATION_ENDPOINT (TEXT,
            /// 1..=AUTHORIZATION_ENDPOINT_MAX bytes), the instance's browser-redirect authorization endpoint, which
            /// the plugin found at open (an identity provider discovery document). Written by `Open::settled`, LAST, after
            /// INSTANCE and any CONFIG / CORE_CFG*, at most one, and only when no D_ENDPOINT_PATH position of purpose
            /// BROWSER_REDIRECT holds an operator value. Core reads it once, at open: an absolute `https` URL
            /// (`http` only on a loopback host: IP loopback or `localhost`) with no user info. It pins the URL's
            /// ORIGIN for the generation as the one origin a browser login of this instance may be sent to, and
            /// grants nothing else: no fetch reach, no private reach, never an operator-named host, never written
            /// back. Nothing re-states it at refresh; a reload opens again and pins again. A statement beside an
            /// operator value at a browser-redirect position, or one core cannot read as above, refuses the open;
            /// a second one, one that is not the answer's last record, or one in any other answer is a FAULT.
            AUTHORIZATION_ENDPOINT = 0x010F;
            /// verify answer instead of a verdict: "look up the core-issued credential with this id" (text).
            /// Core looks it up under this plugin's D_ISSUED_KIND and calls the same method again with
            /// AuthReq.issued set (sync verify) or Q_ISSUED added (verify_io). At most once per request.
            ISSUED_WANTED = 0x0108;
            /// verify_io request encoding of AuthReq (text/bytes, PAIR* for headers, FACT(F_NOW_S)): Q_METHOD,
            /// Q_PATH, Q_QUERY, Q_AUTHORITY, PAIR*, Q_PEER, Q_TLS_CERT, Q_BODY, Q_ISSUED? (only after a lookup),
            /// FACT(F_NOW_S). Q_METHOD, Q_PATH, Q_QUERY, PAIR* and Q_BODY are also `serve` request records.
            /// D-AUTH-VERIFY-IO: `verify_io` and the four records only its request uses are back at their
            /// pre-removal numbers (0x0113 Q_PEER, 0x0114 Q_TLS_CERT, 0x0116 Q_ISSUED, 0x0117 Q_AUTHORITY).
            /// Shipping images outside this tree implement it, so it is never "named by no image":
            /// tests/fleet_consumers.rs holds every fleet consumer to the contract.
            Q_METHOD = 0x0110;
            Q_PATH = 0x0111;
            Q_QUERY = 0x0112;
            Q_PEER = 0x0113;
            Q_TLS_CERT = 0x0114;
            Q_BODY = 0x0115;
            Q_ISSUED = 0x0116;
            /// verify_io: AuthReq.authority (text).
            Q_AUTHORITY = 0x0117;
            /// Round 29, `serve` request: the `provisioning.clients` entry name core matched the caller to (text).
            Q_CLIENT = 0x0118;
            /// Round 29, `serve` answer: SV_STATUS (Pod U32Rec, 200..=599), SV_HEADER* (pair shape), SV_BODY? (bytes).
            SV_STATUS = 0x0140;
            SV_HEADER = 0x0141;
            SV_BODY = 0x0142;
            /// 1.6 growth (A1), `frame` answer: FR_OUT (bytes, the whole wrapped message, at most the payload
            /// length + 4 KiB) and FR_CHAIN_NEXT (bytes, 1..=1024, the state core passes to the next frame). Both
            /// exactly once; any other tag is a FAULT.
            FR_OUT = 0x0143;
            FR_CHAIN_NEXT = 0x0144;
            /// login inputs.
            L_RETURN_TO = 0x0120;
            L_REDIRECT_URI = 0x0121;
            L_STATE_KEY = 0x0122;
            L_CALLBACK_QUERY = 0x0123;
            L_STATE = 0x0124;
            L_USERNAME = 0x0125;
            L_PASSWORD = 0x0126;
            /// login input: L_CONNECT (text: the configured upstream name) marks a caller-connection login
            /// (consent for an upstream on behalf of the verified caller, §12.12); L_SCOPE (text) the scope wanted.
            L_CONNECT = 0x0127;
            L_SCOPE = 0x0128;
            /// Round 22, login input core mints (text): L_NONCE (BEGIN and COMPLETE: the login nonce). 1.6.0: a
            /// plugin whose protocol uses a proof key makes the challenge and verifier itself (host random +
            /// digest) and keeps the verifier in its sealed STATE; core sends neither.
            L_NONCE = 0x012A;
            /// outbound inputs: O_METHOD, O_URL, PAIR* headers, O_BODY_SHA256 (32 bytes, if FB_NEEDS_BODY_HASH),
            /// O_CALLER_CRED* (pair shape: the inbound credential header name and raw value core verified for
            /// this request; present only to an instance whose image states FB_PASSTHROUGH and only when core
            /// lends this request's own credential to the binding), O_SCOPE (text,
            /// space-separated: the per-call down-scope the plane stated as UP_SCOPE; round 22: sent only to a
            /// binding whose style declared STYLE_SCOPE, e.g. RFC 8693 exchange), O_CALLER_GRANT (the stored
            /// grant blob of the verified caller for this upstream; round 22: only to a binding whose style
            /// declared STYLE_CALLER, and only when core holds one, §12.12).
            O_METHOD = 0x0130;
            O_URL = 0x0131;
            O_BODY_SHA256 = 0x0132;
            O_CALLER_CRED = 0x0133;
            O_SCOPE = 0x0134;
            O_CALLER_GRANT = 0x0135;
            /// 1.6 growth (A1), `frame` request: FR_HEAD (Pod FrameRec; flags = FRAME_LAST?), FR_CHAIN (the current
            /// chain state, 1..=1024 bytes, as CHAIN_SEED or the last FR_CHAIN_NEXT gave it), FR_PAYLOAD (the message
            /// to wrap, possibly empty), FACT(F_NOW_S) from core's clock.
            FR_PAYLOAD = 0x0136;
            FR_CHAIN = 0x0137;
            FR_HEAD = 0x0138;
            /// describe: the core-issued credential kind this plugin may look up (text, a request-signing scheme's name). At most one.
            D_ISSUED_KIND = 0x0181;
            /// Round 12, describe: IssuedShapeRec + 3 × TEXT. Exactly one when D_ISSUED_KIND is declared, none
            /// otherwise (DescribeInvalid).
            D_ISSUED_SHAPE = 0x0183;
            /// describe: one outbound style this plugin implements (text; a header-credential, a token-exchange or a request-signing
            /// plugin each names its own style). Core validates a binding's
            /// `style` against these at config load; one auth instance is one outbound binding (§12.18).
            D_OUTBOUND_STYLE = 0x0182;
            /// Round 22, describe: what one declared style consumes (Pod MaskRec, mask = STYLE_*; tail = the style
            /// word, which must be one of this image's D_OUTBOUND_STYLE items; at most one per style; absent = 0;
            /// else DescribeInvalid). Core alone derives from it the upstream credential mode and O_SCOPE (§12.18).
            D_STYLE_FLAGS = 0x0184;
            /// Auth 4.0, describe, the body-coverage statement (Pod U64Rec; at most one; only with
            /// FB_NEEDS_BODY, else DescribeInvalid): the most body bytes this image's credential covers. An
            /// image states whether its credential covers the body and how: FB_NEEDS_BODY_HASH = a digest
            /// carried in the head (the engine hands the digest, never the body); FB_NEEDS_BODY with this item
            /// = the body itself, up to the stated size (a longer body is refused by the engine before
            /// `verify`). Neither bit = head only: auth runs on the head, and the body is read only for a
            /// verified caller.
            D_BODY_MAX = 0x0185;
            /// 1.6 growth, describe: the `WWW-Authenticate` value (TEXT, 1..=256 bytes) core sends on a 401 for a
            /// route this instance is bound to; core substitutes `{public_url}` and `{mount}` at mount. At most one.
            /// Those two are the only brace words the text may hold (`challenge_ok`); any other is DescribeInvalid,
            /// so the text cannot ask core for route facts.
            D_CHALLENGE = 0x0186;
            /// 1.6 growth, describe or `open` answer: CarrierRec + nested DC_FIELD, DC_SCHEME?: one credential
            /// carrier this instance reads (CF_* place, CF_PROOF flag). Core strips every declared carrier of every
            /// admitted instance from upstream requests and hands the presented ones to verify. At most 16.
            D_CARRIER = 0x0187;
            /// Nested in D_CARRIER: TEXT field name, lowercase `[a-z0-9_-]{1,128}`.
            DC_FIELD = 0x0188;
            /// Nested in D_CARRIER: TEXT scheme word (`[A-Za-z0-9._-]{1,32}`) a header value starts with.
            DC_SCHEME = 0x0189;
            /// 1.6 growth, describe: ServePublicRec + TEXT path pattern: a public route core mounts for this
            /// instance and serves through `serve`, with no caller authentication (core rate-limits and caps the
            /// body). SP_WELL_KNOWN: under `/.well-known/`, else under the instance's public mount. Requires
            /// M_SERVE. At most 16.
            D_SERVE_PUBLIC = 0x018A;
            /// 1.6 growth, describe: nested TEXT style word (one of D_OUTBOUND_STYLE), TEXT JSON Schema of that
            /// style's binding settings. At most one per style.
            D_STYLE_SCHEMA = 0x018B;
            /// 1.6 growth, describe: TEXT style word (one of D_OUTBOUND_STYLE), at most one per style: this image's
            /// `check` judges that style's credential when core hands it resolved. For a binding of that style,
            /// `busbar --validate` runs one more DRY_RUN `check` in which every D_SECRET_PATH node is bound as a
            /// D_REF_PATH node (the resolved value as a JSON string, registered in the instance's scrub set);
            /// the check makes no Need and no host call. A REFUSED answer is shown as the provider's
            /// credential refusal with the image's text. Core never reads the credential itself; an image
            /// that states no such item is never called this way.
            D_JUDGE_CREDENTIAL = 0x018C;
            /// 1.6 growth (A4), describe: Pod MaskRec, mask = the route vocabulary's method bits (non-zero, at most
            /// one item). It marks the image a RESPONDER: core runs it before every verifier on every head of its
            /// chain (routed, unrouted and wrong-method), never caches its answer, never takes an identity from it
            /// and lets it answer RSP_STATUS only for a method in `mask`. A responder states no
            /// D_CARRIER (DescribeInvalid otherwise), so it never sees a credential and core strips nothing for it.
            D_RESPONDER = 0x018D;
            /// 1.6 growth, verify input in record form: V_METHOD (TEXT), V_URL (TEXT, the absolute URL as the
            /// client addressed it), V_FIELD* (pair shape: each presented carrier this instance declared, proof
            /// fields included, and nothing else).
            V_METHOD = 0x0119;
            V_URL = 0x011A;
            V_FIELD = 0x011B;
        }
        consts {
            REQUIRED: u64 = 0;
        /// rc.2 HANDSHAKE (generic + kind): the records an auth `open` answer may carry after the generic INSTANCE,
        /// CONFIG and CORE_CFG* part: its AUTHORIZATION_ENDPOINT statement, last. The generic part reads this list and
        /// names no auth tag.
            START_FACTS: &[u16] = &[tag::AUTHORIZATION_ENDPOINT];
            LOGIN_BEGIN: u32 = 1;
            LOGIN_COMPLETE: u32 = 2;
            LOGIN_CREDENTIAL: u32 = 3;
            REQ_ISSUED_LOOKED_UP: u32 = 1;
        /// INTERFACE-MOVE row 26: the longest AUTHORIZATION_ENDPOINT text, in bytes (the ENDPOINT dest bound).
            AUTHORIZATION_ENDPOINT_MAX: u32 = 2048;
        /// refusal codes
        /// (these go to core only; core maps them to generic codes before anything is rendered, §12.15)
            NOT_MINE: u32 = 0x100;
            BAD_CREDENTIAL: u32 = 0x101;
            EXPIRED: u32 = 0x102;
            SECURITY_CHECK: u32 = 0x103;
        /// The credential names a key (e.g. a JWKS `kid`) not in the keys this instance fetched. Core runs
        /// `refresh` once, single-flight per instance and at most once per `auth.unknown_key_refresh_s`
        /// (default 30 s), then re-runs the same verify once; a second KEYS_STALE, or a refresh core declined
        /// by the rate limit, is treated as BAD_CREDENTIAL. The plugin never refetches on its own.
            KEYS_STALE: u32 = 0x104;
        /// facts
            F_CACHE_S: u32 = 0x100;
            F_EXPIRES_AT_S: u32 = 0x101;
            F_NEXT_REFRESH_S: u32 = 0x102;
            F_NOW_S: u32 = 0x103;
        /// Round 23, outbound input (FACT, seconds): the least remaining validity core accepts for a held
        /// credential (its refresh-ahead margin, §12.2). A fact core states; the plugin compares, never chooses.
            F_MIN_VALID_S: u32 = 0x104;
        /// describe fact bits
            FB_NEEDS_BODY: u64 = 1;
            FB_NEEDS_BODY_HASH: u64 = 2;
            FB_OPERATOR: u64 = 4;
        /// FB_PASSTHROUGH: a capability of the style, not a mode: its `outbound` can write a credential core lends it
        /// (the verified caller's own, O_CALLER_CRED). Core lends one only to an instance whose image states it.
            FB_PASSTHROUGH: u64 = 8;
        /// Round 22, D_STYLE_FLAGS: STYLE_SCOPE = the style reads O_SCOPE (core sends it and keys CredKey.scope);
        /// STYLE_CALLER = the style presents the verified caller's own grant (core resolves the mode to caller).
            STYLE_SCOPE: u64 = 1;
            STYLE_CALLER: u64 = 2;
        /// Round 24: STYLE_PER_REQUEST = the style's credential is bound to one request (a request-signing scheme, a header read
        /// per call); core never caches or shares it (§12.2 rule 5). Without it, F_CACHE_S 0 = already expired.
            STYLE_PER_REQUEST: u64 = 4;
        /// 1.6 growth (A1): STYLE_FRAME = the style wraps every message of a held stream (`frame`). Only with
        /// STYLE_PER_REQUEST on the same style and M_FRAME on the image, never with STYLE_CALLER (DescribeInvalid
        /// otherwise). Its `outbound` answers CHAIN_SEED.
            STYLE_FRAME: u64 = 8;
        /// Round 8, describe fact bits: which login this plugin offers (today's LOGIN_KIND_REDIRECT /
        /// LOGIN_KIND_CREDENTIAL). REDIRECT: `login` answers BEGIN/COMPLETE (browser redirect).
        /// CREDENTIAL: `login` answers CREDENTIAL (a username/password form). A plugin that declares
        /// `login` sets exactly one; a plugin without `login` sets neither (DescribeInvalid otherwise).
            FB_LOGIN_REDIRECT: u64 = 16;
            FB_LOGIN_CREDENTIAL: u64 = 32;
        /// Round 29 (auth v4, dev's CAP_PROVISION): the image serves `serve` under core's provisioning mount
        /// and may use the DIRECTORY Need (§6.1) from `serve` and `refresh`. Requires `serve` (DescribeInvalid
        /// otherwise, and `serve` without it).
        /// E.9: keep, implemented by a provisioning image outside this tree: FB_PROVISION, `serve`, the SV_*
        /// answers and the DIRECTORY step. If that image does not implement them by the lock they are cut
        /// and return as auth 3.1.
            FB_PROVISION: u64 = 64;
        /// The identity vocabulary this version of the auth contract uses (in the auth fingerprint).
            USES_IDENTITY: u64 = crate::vocab::identity1::FP;
            M_VERIFY: u64 = 1 << 0;
            M_LOGIN: u64 = 1 << 1;
            M_OUTBOUND: u64 = 1 << 2;
            M_REFRESH: u64 = 1 << 3;
            M_SERVE: u64 = 1 << 4;
            M_FRAME: u64 = 1 << 5;
        /// D-AUTH-VERIFY-IO: the I/O verify, restored additively in the next free slot (its pre-removal bit,
        /// 1 << 1, is M_LOGIN's now; no 1.6 slot moves). Declared instead of M_VERIFY by an image whose
        /// check needs I/O (a provider API, a directory, a JWKS fetched on demand).
            M_VERIFY_IO: u64 = 1 << 6;
        /// 1.6 growth (A1), FrameRec.flags: the orderly end of the held stream (UP_END).
            FRAME_LAST: u32 = 1;
        /// 1.6 growth, verdict facts of a `verify` answer. VF_AUDIENCE (FACT_TEXT ≤ 512 bytes): the opaque
        /// audience the credential is bound to; core compares it with the route's configured audience.
        /// VF_BOUND (FACT 1): the credential is sender-constrained and its proof (a CF_PROOF carrier) verified.
        /// VF_LIVE_UNTIL (FACT, seconds since the epoch): the verdict stands until then.
            VF_AUDIENCE: u32 = 0x105;
            VF_BOUND: u32 = 0x106;
            VF_LIVE_UNTIL: u32 = 0x107;
        /// 1.6 growth, CarrierRec.place and flags; ServePublicRec.flags.
            CF_HEADER: u32 = 1;
            CF_QUERY: u32 = 2;
            CF_COOKIE: u32 = 3;
            CF_PROOF: u32 = 1;
            SP_WELL_KNOWN: u32 = 1;
        }
        // 0x0100..=0x0102: round 1's kind-local identity tags. 1.6.0 (D9): 0x0180 (the old request
        // header item: an auth instance states D_CARRIER only), 0x0129 and 0x012B (the core-made
        // login challenge and verifier: a login plugin makes its own and keeps it in its STATE).
        retired { 0x0100, 0x0101, 0x0102, 0x0129, 0x012B, 0x0180 }
        // Auth revision 2 (H-MCP-AUTHZ, Owner-Ruling ABI-CHANGE-IS-ROUTINE): the member-challenge seam, routine
        // ADDED items hashed into ADDITIONS_FP, never FP, so images built at revision 1 keep loading, are never
        // sent L_CHALLENGE / L_PRIOR_GRANT and cannot state STYLE_CHALLENGE (§12.12 rules C1-C6).
        added {
            tags {
                /// Auth revision 2, BEGIN input (TEXT, 1..=1024 bytes): the member's `Bearer` challenge (its
                /// `WWW-Authenticate` text as the plane stated it in F_AUTH_CHALLENGE) the caller's connect URL was
                /// minted with (§12.12 C5). Sent only to a caller-connection login of a style that declared
                /// STYLE_CHALLENGE, and only when the connect row carries one. Core reads only its `error` and
                /// `scope` parameters (C2, C3); the plugin derives what it asks for from it.
                L_CHALLENGE = 0x012C, since = 2, absent = not_stated;
                /// Auth revision 2, BEGIN input (bytes): the caller's stored grant for the upstream, exactly the
                /// bytes core passes as O_CALLER_GRANT (opaque to core), so a step-up keeps what the caller already
                /// holds (§12.12 C2). Sent only beside L_CONNECT to a style that declared STYLE_CHALLENGE, and only
                /// when core holds a grant.
                L_PRIOR_GRANT = 0x012D, since = 2, absent = not_stated;
            }
            consts {
                /// Auth revision 2, D_STYLE_FLAGS: STYLE_CHALLENGE = connect after the member's challenge (§12.12
                /// C1-C6). Only with STYLE_CALLER on the same style (DescribeInvalid otherwise, and from an image
                /// built below revision 2). Core then makes one uncredentialed first-contact attempt for a caller
                /// with no grant, hands the member's challenge to BEGIN (L_CHALLENGE, L_PRIOR_GRANT) and caps
                /// challenged re-authorizations. Absent = today's behaviour: connect before any dial.
                STYLE_CHALLENGE: u64 = 16, since = 2;
            }
        }
        /// Hot, pure compute: no Need, no allocation needed. Answer: ID_SUBJECT, ID_GROUP*, ID_CLAIM*, STRIP*,
        /// FACT(F_CACHE_S)?, FACT(F_EXPIRES_AT_S)?; or ISSUED_WANTED (request-signing-style key lookup; when the second
        /// call comes with `issued` empty, compute the same constant-time path against a dummy key and refuse
        /// BAD_CREDENTIAL). No credential this plugin recognises: REFUSED NOT_MINE. A signed request adds REPLAY.
        /// Keys it needs (JWKS, token hashes) were fetched in open or refresh; an unknown key id is REFUSED
        /// KEYS_STALE (core refreshes and asks again).
        sync fn verify(&self, h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, req, out); Err(crate::fail::Fail::unsupported()) }
        /// Interactive login. BEGIN(L_RETURN_TO, L_REDIRECT_URI, L_STATE_KEY, L_NONCE, L_CONNECT?, L_SCOPE?,
        /// L_CHALLENGE?, L_PRIOR_GRANT? (auth revision 2, a STYLE_CHALLENGE style's connect login only)):
        /// REDIRECT + STATE. The plugin puts L_STATE_KEY in the URL's `state` parameter and L_NONCE in `nonce`
        /// where its protocol has one; a proof key its protocol needs it makes itself and keeps in STATE.
        /// COMPLETE(L_CALLBACK_QUERY, L_STATE, L_REDIRECT_URI, L_NONCE, L_CONNECT?): it presents its own proof
        /// key from STATE and binds an id_token to L_NONCE; ID_*... for a user login, GRANT for a caller
        /// connection. Core mints the state key and nonce (one copy, core's); 1.6.0: core sends no proof key.
        /// CREDENTIAL(L_USERNAME, L_PASSWORD): ID_*.... Core stores STATE and finds it by state key.
        /// Round 21, outcomes other than an answer: the identity provider (or, for L_CONNECT, the upstream's
        /// authorization server) was not reached or answered an error = FAILED (F_UNAVAILABLE, F_TIMEOUT,
        /// F_BUSY or F_UPSTREAM) with the provider's Retry-After, if it sent one, as
        /// `with_fact(FACT_RETRY_AFTER_S, s)` (today's LOGIN_OUTAGE + `retry_after_extensions`); a state, nonce,
        /// PKCE or issuer check failed = REFUSED SECURITY_CHECK; the provider declined the user = any other
        /// REFUSED. The plugin never chooses the page, the status or the delay core shows (§8.3 login outcomes).
        async fn login(&self, h: &'static Host, step: u32, input: ChainBytes) -> Result<Reply, Fail> { let _ = (h, step, input); Err(crate::fail::Fail::unsupported()) }
        /// Credentials for one upstream request (O_* records), for the one binding this instance was opened with
        /// (style, credential handle and settings are its config, §12.18). Answer: SET_HEADER*, SET_QUERY*, GRANT_UPDATE?,
        /// FACT(F_CACHE_S) (round 24: a style whose credential is per request declares STYLE_PER_REQUEST and core
        /// ignores F_CACHE_S for it; for any other style 0 = already expired, §12.2 rule 5). Core's credential cache keys on
        /// (auth instance, upstream, O_SCOPE hash only for a STYLE_SCOPE style, caller subject hash when
        /// O_CALLER_GRANT was sent). Round 23 (185): F_CACHE_S is a fact, never a margin: the credential's whole
        /// remaining validity as its issuer stated it (`expires_in`, or the held grant's expiry − F_NOW_S); core
        /// alone subtracts its refresh-ahead margin, single-flights the mint, rate-floors it and keeps the failure
        /// window (§12.2 `CredentialCache`). Every request carries FACT(F_MIN_VALID_S) = core's margin: a style
        /// that presents a credential it holds (a caller grant's access token) refreshes it when its remaining
        /// validity is below that, and otherwise presents it; a style that mints per call ignores it. One call =
        /// at most one mint: the plugin never retries, waits, caches, de-duplicates or schedules a mint.
        async fn outbound(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> { let _ = (h, req); Err(crate::fail::Fail::unsupported()) }
        /// Cold, scheduled by core (on F_NEXT_REFRESH_S, and once after a KEYS_STALE verify): re-fetch keys or
        /// metadata into instance state. Answer: FACT(F_NEXT_REFRESH_S)?. Round 29: an FB_PROVISION image may pull
        /// its upstream directory here with DIRECTORY Needs (`pull: true`).
        async fn refresh(&self, h: &'static Host) -> Result<Reply, Fail> { let _ = h; Err(crate::fail::Fail::unsupported()) }
        /// Round 29 (auth v4 provisioning; FB_PROVISION only). One HTTP request core routed to this instance's
        /// provisioning mount `/provision/<instance>/*`, from a client core already authenticated (§12.29). req =
        /// Q_METHOD, Q_PATH (the path below the mount), Q_QUERY, PAIR* headers (never `authorization`, a cookie or
        /// any header the instance reads credentials from), Q_BODY, Q_CLIENT. The plugin maps its provisioning protocol
        /// onto DIRECTORY Needs and answers SV_STATUS, SV_HEADER*, SV_BODY?; it never authenticates the client, never
        /// decides a deprovision limit and never touches a principal (core's, §12.29).
        async fn serve(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> { let _ = (h, req); Err(crate::fail::Fail::unsupported()) }
        /// 1.6 growth (A1, optional: M_FRAME, a STYLE_FRAME style only). Wrap one message of a held stream for the
        /// one binding this instance was opened with. req = FR_HEAD (FrameRec), FR_CHAIN, FR_PAYLOAD, FACT(F_NOW_S).
        /// Answer: FR_OUT (the wrapped message, at most payload + 4 KiB) and FR_CHAIN_NEXT (1..=1024 bytes).
        /// Contract: the chain state is opaque to core and may carry the style's session material; core keeps
        /// it per far-end attempt and replaces it only on an OK answer, so a failed call never advances the chain
        /// (REFUSED or FAILED cuts the far end). Core never requires a custody read per frame; the plugin reads its
        /// credential through custody per call exactly as `outbound` does, holds no state, and derives any
        /// date-scoped key from each F_NOW_S. Core writes FR_OUT as one binary message on a message carrier (or
        /// as body bytes of an open body). A zero-length payload without FRAME_LAST is passed to the style,
        /// which may refuse it. With FRAME_LAST the payload is empty and FR_OUT is the stream's terminator.
        async fn frame(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> { let _ = (h, req); Err(crate::fail::Fail::unsupported()) }
        /// D-AUTH-VERIFY-IO (M_VERIFY_IO): the same verdict as `verify` when checking needs I/O (a provider API,
        /// a directory, a directory bind), so it may make Needs. req = Q_METHOD, Q_PATH, Q_QUERY, Q_AUTHORITY, PAIR*
        /// (headers), Q_PEER, Q_TLS_CERT, Q_BODY, Q_ISSUED? (only on the second call after ISSUED_WANTED), then
        /// FACT(F_NOW_S): AuthReq's fields in order. The answer grammar is `verify`'s (ID_*, STRIP*, FACT*,
        /// REPLAY?, or ISSUED_WANTED; REFUSED NOT_MINE / BAD_CREDENTIAL / KEYS_STALE ...). Declare exactly one of
        /// verify or verify_io; core calls verify when both are declared.
        async fn verify_io(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> { let _ = (h, req); Err(crate::fail::Fail::unsupported()) }

        extras {
            /// The auth revision that introduced STYLE_CHALLENGE (its `since`, the one ADDED constant): an image
            /// built below it cannot state the flag (the loader judges it by the image's `Additions::revision`).
            pub const STYLE_CHALLENGE_SINCE: u32 = ADDED_CONST_SINCE[0];

            /// The longest L_CHALLENGE text (1 KiB, the plane's F_AUTH_CHALLENGE bound).
            pub const L_CHALLENGE_MAX: usize = 1024;

            /// D_CHALLENGE text rule: 1..=256 bytes, and every `{`..`}` word is `{public_url}` or `{mount}`.
            pub fn challenge_ok(text: &str) -> bool {
                if !(1..=256).contains(&text.len()) {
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

            /// The host side of the auth kind: a typed face over busbar-ffi's `Instance` (IF §10.4).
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
                /// Bind. Done by the loader only, after admit; None when `inst` is not an auth instance.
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

/// The parts a `AuthReq` puts in a call: its fields', in order (`kind!` lists them as `FIELD_PARTS`).
impl crate::call::Parts for auth::AuthReq<'_> {
    const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
}
