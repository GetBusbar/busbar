// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's half of the auth kind's records (see [`super`]): every request writer (verify_io, login, outbound,
//! serve, frame), the verify view (`AuthReq`) and every reader of what an auth image answers or describes
//! (IF §8.3, §8.8). Core keeps the verdicts and policy it makes of what these read.

use std::ops::ControlFlow;

use crate::auth::{self as abi, AuthReq, FrameRec, IssuedShapeRec, tag as t};
use crate::host_side::answer::Answer;
use crate::records::{
    FactRec, FactTextRec, Full, MaskRec, RecErr, Records, U32Rec, U64Rec, Writer, tag,
};
use crate::secure::SecureVec;
use crate::types::{Bytes, Pair, Slice, Str};

/// authority = h2/h3 `:authority`, else the h1 `Host` value (AuthReq.authority, Q_AUTHORITY); core fills it from
/// the request it parsed, once per request, alongside `headers`.
pub struct AuthIn<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub authority: &'a str,
    pub headers: &'a [Pair<'a>],
    pub peer: &'a str,
    pub tls_peer_cert: &'a [u8],
    pub body: &'a [u8],
    pub now_s: u64,
}

pub enum LoginIn<'a> {
    /// `nonce` is core-minted (L_NONCE), bound to the login's sealed state row and passed on BEGIN and COMPLETE.
    /// Core mints no protocol proof: a plugin that needs PKCE mints it itself (host `random` and digest) and keeps
    /// the verifier in its own STATE, which core seals.
    Begin {
        return_to: &'a str,
        redirect_uri: &'a str,
        state_key: &'a str,
        nonce: &'a str,
        connect: Option<&'a str>,
        scope: Option<&'a str>,
        /// Auth revision 2 (L_CHALLENGE, a STYLE_CHALLENGE connect login only): the member's `Bearer` challenge
        /// the caller's connect URL was minted with (§12.12 C5).
        challenge: Option<&'a str>,
        /// Auth revision 2 (L_PRIOR_GRANT, a STYLE_CHALLENGE connect login only): the caller's stored grant
        /// (the O_CALLER_GRANT bytes, opaque to core), when core holds one.
        prior_grant: Option<&'a [u8]>,
    },
    Complete {
        callback_query: &'a str,
        state: &'a [u8],
        redirect_uri: &'a str,
        nonce: &'a str,
        connect: Option<&'a str>,
    },
    Credential {
        username: &'a str,
        password: &'a [u8],
    },
}

/// Head lines read where they live, handed out in order (an outbound binding's head, §13 round 22).
pub trait Lines: Sync {
    /// Hands each line to `line` in order and stops at the first `Break`, which it answers.
    fn each(&self, line: &mut dyn FnMut(Pair<'_>) -> ControlFlow<()>) -> ControlFlow<()>;
}

/// The head an outbound binding is lent: lines already laid out as pairs, or lines read in place (core's
/// upstream head: the plane's lines, then the transport's defaults), so no list of pairs is built for it.
#[derive(Clone, Copy)]
pub enum Head<'a> {
    /// Lines already laid out as pairs.
    Pairs(&'a [Pair<'a>]),
    /// Lines read where they live.
    Lent(&'a dyn Lines),
}

impl Default for Head<'_> {
    fn default() -> Self {
        Self::Pairs(&[])
    }
}

impl<'a> From<&'a [Pair<'a>]> for Head<'a> {
    fn from(pairs: &'a [Pair<'a>]) -> Self {
        Self::Pairs(pairs)
    }
}

impl Lines for Head<'_> {
    fn each(&self, line: &mut dyn FnMut(Pair<'_>) -> ControlFlow<()>) -> ControlFlow<()> {
        match self {
            Self::Pairs(pairs) => {
                for pair in *pairs {
                    line(*pair)?;
                }
                ControlFlow::Continue(())
            }
            Self::Lent(lines) => lines.each(line),
        }
    }
}

/// caller_cred = the inbound credential header(s) core verified for this request, set only when the route
/// enables passthrough and the outbound plugin declared FB_PASSTHROUGH (encoded as O_CALLER_CRED*).
/// scope = the plane's UP_SCOPE for this exchange (O_SCOPE), round 22: Some only for a STYLE_SCOPE binding.
/// caller_grant = the verified caller's stored grant for this upstream when the binding is caller-mode
/// (`UpstreamAuth.caller`, STYLE_CALLER) and core holds one (O_CALLER_GRANT).
pub struct UpstreamIn<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: Head<'a>,
    pub body_sha256: Option<[u8; 32]>,
    pub caller_cred: &'a [Pair<'a>],
    pub scope: Option<&'a str>,
    pub caller_grant: Option<&'a [u8]>,
    /// core's refresh-ahead margin in seconds (`CredPolicy.refresh_ahead_s`), written as FACT(F_MIN_VALID_S).
    pub min_valid_s: u32,
    /// 1.6 growth (A1): the binding's style declared STYLE_FRAME, so its answer must carry CHAIN_SEED (and any
    /// other style's answer must not). Read by the answer decoder only; nothing is written for it.
    pub framed: bool,
}

pub struct OutboundAnswer {
    pub headers: Vec<(Box<str>, SecureVec)>,
    pub query: Vec<(Box<str>, SecureVec)>,
    pub cache_s: u32,
    pub grant_update: Option<SecureVec>,
    /// 1.6 growth (A1): CHAIN_SEED, present exactly when the binding's style is STYLE_FRAME (1..=1024 bytes).
    pub chain_seed: Option<SecureVec>,
}

/// 1.6 growth (A1), one `frame` call (auth `M_FRAME`): wrap one message of a held stream. `chain` = the current
/// state (CHAIN_SEED, then each [`FrameOut::chain_next`]), `payload` = the message (possibly empty), `last` = the
/// orderly end (FRAME_LAST; the payload is then empty), `now_s` = core's clock reading for this operation.
pub struct FrameIn<'a> {
    pub chain: &'a [u8],
    pub payload: &'a [u8],
    pub last: bool,
    pub now_s: u64,
}

/// 1.6 growth (A1), a `frame` OK answer: `out` = FR_OUT (the wrapped message, at most the payload length +
/// 4 KiB), `chain_next` = FR_CHAIN_NEXT (1..=1024 bytes). Core replaces the attempt's state only on OK.
pub struct FrameOut {
    pub out: Vec<u8>,
    pub chain_next: SecureVec,
}

/// 1.6 growth (E01, D_CARRIER `place`): where a declared credential carrier is presented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierPlace {
    /// CF_HEADER: a request header.
    Header,
    /// CF_QUERY: a query parameter.
    Query,
    /// CF_COOKIE: a cookie.
    Cookie,
}

/// 1.6 growth (E01, D_CARRIER): one credential carrier an auth image declares it reads. Core strips every declared
/// carrier of every admitted instance from upstream requests and hands the presented ones to verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredCarrier {
    pub place: CarrierPlace,
    /// DC_FIELD: the lowercase field name.
    pub field: Box<str>,
    /// DC_SCHEME: the scheme word a header value starts with (`None` = the whole value is the credential).
    pub scheme: Option<Box<str>>,
    /// CF_PROOF: a proof field presented beside a credential (e.g. a sender-constraint proof), not a credential.
    pub proof: bool,
}

/// Round 29. `path` = the path below the mount; `client` = the matched `provisioning.clients` name.
pub struct ServeIn<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(&'a str, &'a [u8])],
    pub body: &'a [u8],
    pub client: &'a str,
}

pub struct ServeOut {
    pub status: u16,
    pub headers: Vec<(Box<str>, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// Round 12: the shape core mints for one issued kind, from that kind's declaring auth plugin's D_ISSUED_SHAPE
/// (§8.3), via `Registry::issued_shapes` (§11.2). Field-for-field today's busbar-contract `IssuedShape`
/// (auth_calls.rs:285-306), which it replaces; it lives in plugin-loader and the kernel re-exports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IssuedShape {
    pub id_prefix: Box<str>,
    pub id_len: usize,
    pub id_alphabet: Box<str>,
    pub secret_len: usize,
    pub secret_alphabet: Box<str>,
}

/// The verify view of a port request (§8.3 AuthReq): the record the sync `verify` call is handed.
pub fn auth_req<'r>(req: &'r AuthIn<'r>, issued: &'r [u8], flags: u32) -> AuthReq<'r> {
    AuthReq {
        flags,
        _r: 0,
        method: Str::new(req.method),
        path: Str::new(req.path),
        query: Str::new(req.query),
        authority: Str::new(req.authority),
        headers: Slice::new(req.headers),
        peer: Str::new(req.peer),
        tls_peer_cert: Bytes::new(req.tls_peer_cert),
        body: Bytes::new(req.body),
        issued: Bytes::new(issued),
        now_s: req.now_s,
    }
}

/// The longest id prefix a shape may carry, the id length ceiling and the secret length range (IF §8.3).
pub const PREFIX_MAX: usize = 16;
pub const ID_LEN_MAX: usize = 128;
const SECRET_LEN: core::ops::RangeInclusive<usize> = 16..=256;

/// ASCII graphic: 0x21..=0x7E.
fn graphic(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_graphic())
}

/// 2..=94 distinct ASCII graphic characters.
fn alphabet(s: &str) -> bool {
    let mut seen = [false; 128];
    for b in s.bytes() {
        if !b.is_ascii_graphic() || core::mem::replace(&mut seen[usize::from(b)], true) {
            return false;
        }
    }
    (2..=94).contains(&s.len())
}

/// Round 12: D_ISSUED_KIND with its D_ISSUED_SHAPE (validated as §8.3 says), or None when neither is declared.
/// Either one without the other, a second of either, a shape whose tail is not exactly three TEXT records, a
/// prefix that is not ASCII graphic or is over 16 bytes, an alphabet that is not 2..=94 distinct ASCII graphic
/// characters, an `id_len` outside (prefix length, 128] or a `secret_len` outside 16..=256 is RecErr.
pub fn decode_issued_shape(
    describe: Records<'_>,
) -> Result<Option<(Box<str>, IssuedShape)>, RecErr> {
    let mut kind: Option<&str> = None;
    let mut shape: Option<IssuedShape> = None;
    for rec in describe {
        let rec = rec?;
        match rec.tag {
            t::D_ISSUED_KIND => {
                if kind.replace(rec.text()?).is_some() {
                    return Err(RecErr::Size);
                }
            }
            t::D_ISSUED_SHAPE => {
                if shape.is_some() {
                    return Err(RecErr::Size);
                }
                let (head, tail) = rec.pod_tail::<IssuedShapeRec>()?;
                let mut parts = Records::new(tail);
                let mut text = || -> Result<&str, RecErr> {
                    match parts.next_rec() {
                        Some(Ok(r)) if r.tag == tag::TEXT => r.text(),
                        Some(Ok(r)) => Err(RecErr::Unknown(r.tag)),
                        Some(Err(e)) => Err(e),
                        None => Err(RecErr::Size),
                    }
                };
                let (prefix, ids, secrets) = (text()?, text()?, text()?);
                if parts.next_rec().is_some() {
                    return Err(RecErr::Size);
                }
                let id_len = usize::try_from(head.id_len).map_err(|_| RecErr::Size)?;
                let secret_len = usize::try_from(head.secret_len).map_err(|_| RecErr::Size)?;
                if prefix.len() > PREFIX_MAX
                    || !graphic(prefix)
                    || !alphabet(ids)
                    || !alphabet(secrets)
                    || id_len <= prefix.len()
                    || id_len > ID_LEN_MAX
                    || !SECRET_LEN.contains(&secret_len)
                {
                    return Err(RecErr::Size);
                }
                shape = Some(IssuedShape {
                    id_prefix: prefix.into(),
                    id_len,
                    id_alphabet: ids.into(),
                    secret_len,
                    secret_alphabet: secrets.into(),
                });
            }
            _ => {}
        }
    }
    match (kind, shape) {
        (None, None) => Ok(None),
        (Some(k), Some(s)) => Ok(Some((k.into(), s))),
        _ => Err(RecErr::Size),
    }
}

/// verify_io: Q_METHOD, Q_PATH, Q_QUERY, Q_AUTHORITY, PAIR* (headers), Q_PEER, Q_TLS_CERT, Q_BODY, Q_ISSUED?
/// (only after a lookup), then FACT(F_NOW_S): `AuthReq`'s fields in order (D-AUTH-VERIFY-IO).
pub fn encode_verify_io(
    w: &mut impl Writer,
    r: &AuthIn<'_>,
    issued: Option<&[u8]>,
) -> Result<(), Full> {
    w.put_text(t::Q_METHOD, r.method)?;
    w.put_text(t::Q_PATH, r.path)?;
    w.put_text(t::Q_QUERY, r.query)?;
    w.put_text(t::Q_AUTHORITY, r.authority)?;
    for h in r.headers {
        w.put_pair(tag::PAIR, h.name.get(), h.value.get())?;
    }
    w.put_text(t::Q_PEER, r.peer)?;
    w.put(t::Q_TLS_CERT, r.tls_peer_cert)?;
    w.put(t::Q_BODY, r.body)?;
    if let Some(id) = issued {
        w.put(t::Q_ISSUED, id)?;
    }
    w.put_fact(abi::F_NOW_S, r.now_s)
}

/// login. BEGIN: L_RETURN_TO, L_REDIRECT_URI, L_STATE_KEY, L_NONCE, L_CONNECT?, L_SCOPE?, L_CHALLENGE?,
/// L_PRIOR_GRANT? (auth revision 2: core states the last two only to a STYLE_CHALLENGE style, which an image
/// below revision 2 cannot declare).
/// COMPLETE: L_CALLBACK_QUERY, L_STATE, L_REDIRECT_URI, L_NONCE, L_CONNECT?. Core sends no PKCE value: a plugin
/// that needs one mints its own and keeps it in its sealed STATE.
/// CREDENTIAL: L_USERNAME, L_PASSWORD.
pub fn encode_login(w: &mut impl Writer, l: &LoginIn<'_>) -> Result<(), Full> {
    match *l {
        LoginIn::Begin {
            return_to,
            redirect_uri,
            state_key,
            nonce,
            connect,
            scope,
            challenge,
            prior_grant,
        } => {
            w.put_text(t::L_RETURN_TO, return_to)?;
            w.put_text(t::L_REDIRECT_URI, redirect_uri)?;
            w.put_text(t::L_STATE_KEY, state_key)?;
            w.put_text(t::L_NONCE, nonce)?;
            if let Some(c) = connect {
                w.put_text(t::L_CONNECT, c)?;
            }
            if let Some(s) = scope {
                w.put_text(t::L_SCOPE, s)?;
            }
            if let Some(c) = challenge {
                w.put_text(t::L_CHALLENGE, c)?;
            }
            if let Some(g) = prior_grant {
                w.put(t::L_PRIOR_GRANT, g)?;
            }
            Ok(())
        }
        LoginIn::Complete {
            callback_query,
            state,
            redirect_uri,
            nonce,
            connect,
        } => {
            w.put_text(t::L_CALLBACK_QUERY, callback_query)?;
            w.put(t::L_STATE, state)?;
            w.put_text(t::L_REDIRECT_URI, redirect_uri)?;
            w.put_text(t::L_NONCE, nonce)?;
            if let Some(c) = connect {
                w.put_text(t::L_CONNECT, c)?;
            }
            Ok(())
        }
        LoginIn::Credential { username, password } => {
            w.put_text(t::L_USERNAME, username)?;
            w.put(t::L_PASSWORD, password)
        }
    }
}

/// outbound: O_METHOD, O_URL, PAIR* (headers), O_BODY_SHA256?, O_CALLER_CRED*, O_SCOPE?, O_CALLER_GRANT?.
/// Round 23 (R3): ends with FACT(F_MIN_VALID_S) = `u.min_valid_s`, on every call.
pub fn encode_outbound(w: &mut impl Writer, u: &UpstreamIn<'_>) -> Result<(), Full> {
    w.put_text(t::O_METHOD, u.method)?;
    w.put_text(t::O_URL, u.url)?;
    // The head is read where it lives; the first line that does not fit ends the walk with `Full`.
    let mut full = Ok(());
    let written = u.headers.each(&mut |h| {
        full = w.put_pair(tag::PAIR, h.name.get(), h.value.get());
        if full.is_ok() {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    });
    if written.is_break() {
        return full;
    }
    if let Some(sum) = &u.body_sha256 {
        w.put(t::O_BODY_SHA256, sum)?;
    }
    for c in u.caller_cred {
        w.put_pair(t::O_CALLER_CRED, c.name.get(), c.value.get())?;
    }
    if let Some(s) = u.scope {
        w.put_text(t::O_SCOPE, s)?;
    }
    if let Some(g) = u.caller_grant {
        w.put(t::O_CALLER_GRANT, g)?;
    }
    w.put_fact(abi::F_MIN_VALID_S, u64::from(u.min_valid_s))
}

/// Round 29, `serve`: Q_METHOD, Q_PATH, Q_QUERY, PAIR* (headers), Q_BODY, Q_CLIENT.
pub fn encode_serve(w: &mut impl Writer, s: &ServeIn<'_>) -> Result<(), Full> {
    w.put_text(t::Q_METHOD, s.method)?;
    w.put_text(t::Q_PATH, s.path)?;
    w.put_text(t::Q_QUERY, s.query)?;
    for (name, value) in s.headers {
        w.put_pair(tag::PAIR, name, value)?;
    }
    w.put(t::Q_BODY, s.body)?;
    w.put_text(t::Q_CLIENT, s.client)
}

/// 1.6 growth (A1): the bounds of a chain state (CHAIN_SEED, FR_CHAIN, FR_CHAIN_NEXT), in bytes.
pub const CHAIN_STATE: core::ops::RangeInclusive<usize> = 1..=1024;
/// 1.6 growth (A1): FR_OUT is at most the payload length plus this many bytes (the style's wrapping).
pub const FRAME_OVERHEAD_MAX: usize = 4096;

/// A chain state (CHAIN_SEED or FR_CHAIN_NEXT) within [`CHAIN_STATE`]; anything else is a malformed answer.
pub fn chain_state(body: &[u8]) -> Result<SecureVec, RecErr> {
    if !CHAIN_STATE.contains(&body.len()) {
        return Err(RecErr::Size);
    }
    Ok(SecureVec::from(body))
}

/// 1.6 growth (A1), `frame`: FR_HEAD (FrameRec, FRAME_LAST?), FR_CHAIN, FR_PAYLOAD, FACT(F_NOW_S).
pub fn encode_frame(w: &mut impl Writer, f: &FrameIn<'_>) -> Result<(), Full> {
    let flags = if f.last { abi::FRAME_LAST } else { 0 };
    w.put_pod(t::FR_HEAD, &FrameRec { flags, _r: 0 })?;
    w.put(t::FR_CHAIN, f.chain)?;
    w.put(t::FR_PAYLOAD, f.payload)?;
    w.put_fact(abi::F_NOW_S, f.now_s)
}

/// 1.6 growth (A1), a `frame` OK answer for a payload of `payload_len` bytes: FR_OUT (at most `payload_len` +
/// [`FRAME_OVERHEAD_MAX`]) and FR_CHAIN_NEXT (within [`CHAIN_STATE`]), each exactly once, METRIC* beside them.
/// Any other tag, a repeat or a missing one is a malformed answer (FAULT, §3).
pub fn decode_frame(records: Records<'_>, payload_len: usize) -> Result<FrameOut, RecErr> {
    let mut out: Option<Vec<u8>> = None;
    let mut next: Option<SecureVec> = None;
    for rec in records {
        let rec = rec?;
        match rec.tag {
            tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD => {}
            t::FR_OUT if out.is_none() => {
                if rec.body.len() > payload_len.saturating_add(FRAME_OVERHEAD_MAX) {
                    return Err(RecErr::Size);
                }
                out = Some(rec.body.to_vec());
            }
            t::FR_CHAIN_NEXT if next.is_none() => next = Some(chain_state(rec.body)?),
            other => return Err(RecErr::Unknown(other)),
        }
    }
    match (out, next) {
        (Some(out), Some(chain_next)) => Ok(FrameOut { out, chain_next }),
        _ => Err(RecErr::Truncated),
    }
}

/// Round 29, a `serve` OK answer: SV_STATUS (200..=599), SV_HEADER*, SV_BODY?.
pub fn decode_serve(a: &Answer<'_>) -> Result<ServeOut, RecErr> {
    decode_serve_records(a.records())
}

/// [`decode_serve`] over the answer's records. METRIC records (generic, decoded once by `decode_metrics`) are
/// skipped; any other record, a record out of order, a second SV_STATUS or SV_BODY, or a status outside
/// 200..=599 is RecErr; no SV_STATUS is `Truncated`.
fn decode_serve_records(records: Records<'_>) -> Result<ServeOut, RecErr> {
    let mut status: Option<u16> = None;
    let mut headers = Vec::new();
    let mut body: Option<Vec<u8>> = None;
    for rec in records {
        let rec = rec?;
        match rec.tag {
            tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD => {}
            t::SV_STATUS if status.is_none() => {
                let v = rec.pod::<U32Rec>()?;
                if v._r != 0 {
                    return Err(RecErr::Reserved);
                }
                status = u16::try_from(v.value)
                    .ok()
                    .filter(|s| (200..=599).contains(s));
                if status.is_none() {
                    return Err(RecErr::Size);
                }
            }
            t::SV_HEADER if status.is_some() && body.is_none() => {
                let (name, value) = rec.pair()?;
                headers.push((Box::from(name), value.to_vec()));
            }
            t::SV_BODY if status.is_some() && body.is_none() => body = Some(rec.body.to_vec()),
            other => return Err(RecErr::Unknown(other)),
        }
    }
    Ok(ServeOut {
        status: status.ok_or(RecErr::Truncated)?,
        headers,
        body: body.unwrap_or_default(),
    })
}

/// INTERFACE-MOVE row 26: the AUTHORIZATION_ENDPOINT statement of an auth `open` answer, or None when the plugin
/// stated none. At most one, and the answer's last record (after INSTANCE and any CONFIG / CORE_CFG*, which the
/// settled decoder reads up to it); its text UTF-8. A second statement, one any record follows, or one that is
/// not text is RecErr, which the loader turns into a FAULT. What the URL may be is core's (the loader's) to judge.
pub fn decode_authorization_statement<'o>(a: &Answer<'o>) -> Result<Option<&'o str>, RecErr> {
    authorization_statement(a.records())
}

/// [`decode_authorization_statement`] over the answer's records.
fn authorization_statement(records: Records<'_>) -> Result<Option<&str>, RecErr> {
    let mut found: Option<&str> = None;
    for rec in records {
        let rec = rec?;
        // The statement is the answer's last record: anything after it, a second one included, is out of place.
        if found.is_some() {
            return Err(RecErr::Size);
        }
        if rec.tag == t::AUTHORIZATION_ENDPOINT {
            found = Some(rec.text()?);
        }
    }
    Ok(found)
}

/// The longest VF_AUDIENCE text a verify answer may state (auth `VF_AUDIENCE`: ≤ 512 bytes).
pub const VF_AUDIENCE_MAX: usize = 512;
/// The longest REPLAY claim key (§8.3 ReplayRec) and the ttl clamp core applies to it.
pub const REPLAY_KEY_MAX: usize = 256;
pub const REPLAY_TTL_S: core::ops::RangeInclusive<u64> = 1..=86_400;

/// The identity of an OK verify answer as the bytes state it: the kept records (the contiguous ID_SUBJECT,
/// ID_GROUP*, ID_CLAIM* prefix of `id_len` bytes, then STRIP*, VF_AUDIENCE), the distilled facts, and the REPLAY
/// claim (key, ttl clamped to 1..=86400). Core wraps it in its `Identity`.
pub struct VerifiedIdentity {
    pub recs: SecureVec,
    pub id_len: u32,
    pub cache_s: Option<u32>,
    pub expires_at_s: Option<u64>,
    pub replay: Option<(SecureVec, u64)>,
    /// VF_BOUND: the instance stated the credential sender-constrained with its proof verified.
    pub bound: bool,
    /// VF_LIVE_UNTIL: seconds since the epoch until which the verdict stands.
    pub live_until_s: Option<u64>,
}

impl core::fmt::Debug for VerifiedIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifiedIdentity")
            .field("identity_bytes", &self.id_len)
            .field("has_replay", &self.replay.is_some())
            .finish_non_exhaustive()
    }
}

/// What one OK verify / verify_io answer said (§8.3): an identity (with or without a REPLAY claim the adapter
/// still has to win), or ISSUED_WANTED with the credential id core is asked to look up.
#[derive(Debug)]
pub enum VerifyRead {
    Identity(VerifiedIdentity),
    IssuedWanted(Box<str>),
}

/// Decodes an OK verify / verify_io answer (§8.3). Identity: ID_SUBJECT first and exactly once, then ID_GROUP*
/// and ID_CLAIM* (in any order between them, but contiguous: no ID_* after the first non-ID record), then STRIP*,
/// FACT(F_CACHE_S)?, FACT(F_EXPIRES_AT_S)?, the verdict facts FACT_TEXT(VF_AUDIENCE)?, FACT(VF_BOUND = 1)?,
/// FACT(VF_LIVE_UNTIL)?, REPLAY? in any order. ISSUED_WANTED stands alone. Generic METRIC
/// records are skipped (they are decoded once, by `decode_metrics`). Every other shape is RecErr, which the
/// adapter turns into a FAULT (BadRecords / UnknownTag).
pub fn decode_verify_ok(mut records: Records<'_>) -> Result<VerifyRead, RecErr> {
    // The kept records are copied frame for frame: `Records` has checked each frame's head and its zero padding,
    // so a frame is byte for byte what `put_text`/`put_pair` would write again. The block starts with only
    // ID_SUBJECT (the first kept record) and grows only for retained frames. Skipped metrics and distilled
    // numeric facts never size its allocation; SecureVec wipes old blocks on growth. ISSUED_WANTED takes none.
    let mut w: Option<SecureVec> = None;
    let kept = |w: &Option<SecureVec>| w.as_ref().map_or(0, |w| w.len());
    let mut id_len: Option<usize> = None;
    let mut subject = false;
    let mut wanted: Option<&str> = None;
    let mut cache_s: Option<u32> = None;
    let mut expires_at_s: Option<u64> = None;
    let mut replay: Option<(SecureVec, u64)> = None;
    let mut audience = false;
    let mut bound: Option<bool> = None;
    let mut live_until_s: Option<u64> = None;
    let mut any = false;
    loop {
        let before = records.rest();
        let Some(rec) = records.next() else {
            break;
        };
        let rec = rec?;
        let frame = before
            .get(..before.len() - records.rest().len())
            .unwrap_or_default();
        if matches!(rec.tag, tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD) {
            continue;
        }
        if wanted.is_some() {
            return Err(RecErr::Unknown(rec.tag));
        }
        match rec.tag {
            tag::ID_SUBJECT if !any => {
                rec.text()?;
                let mut block = SecureVec::with_capacity(frame.len()).map_err(|_| RecErr::Size)?;
                block.extend(frame).map_err(|_| RecErr::Size)?;
                w = Some(block);
                subject = true;
            }
            tag::ID_GROUP if subject && id_len.is_none() => {
                rec.text()?;
                if let Some(w) = &mut w {
                    w.extend(frame).map_err(|_| RecErr::Size)?;
                }
            }
            tag::ID_CLAIM if subject && id_len.is_none() => {
                rec.pair()?;
                if let Some(w) = &mut w {
                    w.extend(frame).map_err(|_| RecErr::Size)?;
                }
            }
            t::ISSUED_WANTED if !any => wanted = Some(rec.text()?),
            other if !subject => return Err(RecErr::Unknown(other)),
            t::STRIP => {
                id_len.get_or_insert(kept(&w));
                rec.text()?;
                if let Some(w) = &mut w {
                    w.extend(frame).map_err(|_| RecErr::Size)?;
                }
            }
            tag::FACT => {
                id_len.get_or_insert(kept(&w));
                let f = rec.pod::<FactRec>()?;
                if f._r != 0 {
                    return Err(RecErr::Reserved);
                }
                match f.key {
                    abi::F_CACHE_S if cache_s.is_none() => {
                        cache_s = Some(u32::try_from(f.value).unwrap_or(u32::MAX));
                    }
                    abi::F_EXPIRES_AT_S if expires_at_s.is_none() => expires_at_s = Some(f.value),
                    // VF_BOUND is FACT 1: any other value is not a verdict this contract defines.
                    abi::VF_BOUND if bound.is_none() && f.value == 1 => bound = Some(true),
                    abi::VF_LIVE_UNTIL if live_until_s.is_none() => live_until_s = Some(f.value),
                    _ => return Err(RecErr::Size),
                }
            }
            tag::FACT_TEXT => {
                id_len.get_or_insert(kept(&w));
                let (f, value) = rec.pod_tail::<FactTextRec>()?;
                if f._r != 0 {
                    return Err(RecErr::Reserved);
                }
                match f.key {
                    abi::VF_AUDIENCE if !audience => {
                        let text = core::str::from_utf8(value).map_err(|_| RecErr::Utf8)?;
                        if text.is_empty() || text.len() > VF_AUDIENCE_MAX {
                            return Err(RecErr::Size);
                        }
                        audience = true;
                        if let Some(w) = &mut w {
                            w.extend(frame).map_err(|_| RecErr::Size)?;
                        }
                    }
                    _ => return Err(RecErr::Size),
                }
            }
            t::REPLAY if replay.is_none() => {
                id_len.get_or_insert(kept(&w));
                let (head, key) = rec.pod_tail::<U64Rec>()?;
                if key.is_empty() || key.len() > REPLAY_KEY_MAX {
                    return Err(RecErr::Size);
                }
                let ttl_s = head.value.clamp(*REPLAY_TTL_S.start(), *REPLAY_TTL_S.end());
                replay = Some((SecureVec::from(key), ttl_s));
            }
            other => return Err(RecErr::Unknown(other)),
        }
        any = true;
    }
    if let Some(id) = wanted {
        return Ok(VerifyRead::IssuedWanted(Box::from(id)));
    }
    let Some(w) = w else {
        return Err(RecErr::Truncated);
    };
    let id_len = u32::try_from(id_len.unwrap_or(w.len())).map_err(|_| RecErr::Size)?;
    Ok(VerifyRead::Identity(VerifiedIdentity {
        recs: w,
        id_len,
        cache_s,
        expires_at_s,
        replay,
        bound: bound.unwrap_or(false),
        live_until_s,
    }))
}

/// Decodes the identity of an OK login answer (ID_* and ordinary METRIC records; no STRIP, FACT or REPLAY, §8.3).
pub fn decode_login_identity(records: Records<'_>) -> Result<VerifiedIdentity, RecErr> {
    // Check the login vocabulary before verify decoding distills numeric facts out of the
    // retained identity bytes. Metrics remain the ordinary shared answer records.
    for rec in records {
        let rec = rec?;
        match rec.tag {
            tag::ID_SUBJECT
            | tag::ID_GROUP
            | tag::ID_CLAIM
            | tag::METRIC
            | tag::LEDGER
            | tag::LEDGER_UNREAD => {}
            other => return Err(RecErr::Unknown(other)),
        }
    }
    match decode_verify_ok(records)? {
        VerifyRead::Identity(id) if id.recs.len() == id.id_len as usize && id.replay.is_none() => {
            Ok(id)
        }
        VerifyRead::Identity(_) => Err(RecErr::Unknown(t::STRIP)),
        VerifyRead::IssuedWanted(_) => Err(RecErr::Unknown(t::ISSUED_WANTED)),
    }
}

/// The most RSP_FIELD records one responder answer may carry, and the most name and value bytes they hold
/// together (A4 design 3, the field rule).
pub const RSP_FIELDS_MAX: usize = 16;
pub const RSP_BYTES_MAX: usize = 8 << 10;
/// The status range an RSP_STATUS may name (A4 design 3).
pub const RSP_STATUS_RANGE: core::ops::RangeInclusive<u32> = 200..=299;

/// Response field names no responder may write (A4 design 3): framing, connection management, the
/// authority, cookies and the fields core alone owns on a refusal. A `proxy-*` name and a pseudo-header are
/// refused beside these by `respond_field_ok`.
const RSP_FORBIDDEN: [&str; 12] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "host",
    "set-cookie",
    "www-authenticate",
    "retry-after",
    "content-type",
];

/// The field rule of one RSP_FIELD (A4 design 3, generic, not CORS-specific): a lowercase token name that is
/// not forbidden, and a value without CR, LF or NUL.
fn respond_field_ok(name: &str, value: &[u8]) -> bool {
    let token =
        |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.!#$%&'*+^`|~".contains(&b);
    !name.is_empty()
        && name.bytes().all(token)
        && !name.starts_with("proxy-")
        && !RSP_FORBIDDEN.contains(&name)
        && !value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

/// What a responder image (D_RESPONDER) said in an OK verify answer (A4): the response fields core writes onto
/// the answer of this request, and the status that ends the walk, if it named one. The fields are kept as their
/// RSP_FIELD frames in one block sized by the answer (no copy per field); `fields()` reads them in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Responded {
    status: Option<u16>,
    frames: Vec<u8>,
}

impl Responded {
    /// RSP_STATUS, if the responder named one (200..=299).
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// The RSP_FIELD records, in the order the responder wrote them: `(lowercase name, value)`.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &[u8])> {
        Records::new(&self.frames).filter_map(|rec| rec.ok().and_then(|rec| rec.pair().ok()))
    }
}

/// Decodes the OK verify answer of a responder image (A4 design 3): RSP_FIELD* under the field rule (at most
/// RSP_FIELDS_MAX fields and RSP_BYTES_MAX name and value bytes), RSP_STATUS? (U32Rec, 200..=299, at most one,
/// and only when `status_allowed`: the head's method is in the image's D_RESPONDER mask). Generic METRIC records
/// are skipped. Any other record (an ID_*, STRIP, FACT, REPLAY or ISSUED_WANTED) is RecErr, which the adapter
/// turns into a FAULT: a responder never identifies.
pub fn decode_respond_ok(
    mut records: Records<'_>,
    status_allowed: bool,
) -> Result<Responded, RecErr> {
    let mut frames: Vec<u8> = Vec::new();
    let mut status: Option<u16> = None;
    let mut count = 0usize;
    let mut bytes = 0usize;
    loop {
        let before = records.rest();
        let Some(rec) = records.next() else {
            break;
        };
        let rec = rec?;
        match rec.tag {
            tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD => {}
            t::RSP_FIELD => {
                let (name, value) = rec.pair()?;
                count += 1;
                bytes += name.len() + value.len();
                if !respond_field_ok(name, value) || count > RSP_FIELDS_MAX || bytes > RSP_BYTES_MAX
                {
                    return Err(RecErr::Size);
                }
                let frame = before
                    .get(..before.len() - records.rest().len())
                    .unwrap_or_default();
                // Only validated fields own storage; skipped metrics never size this buffer.
                frames.extend_from_slice(frame);
            }
            t::RSP_STATUS if status_allowed && status.is_none() => {
                let s = rec.pod::<U32Rec>()?;
                if s._r != 0 {
                    return Err(RecErr::Reserved);
                }
                if !RSP_STATUS_RANGE.contains(&s.value) {
                    return Err(RecErr::Size);
                }
                status = u16::try_from(s.value).ok();
            }
            other => return Err(RecErr::Unknown(other)),
        }
    }
    Ok(Responded { status, frames })
}

/// 1.6.0 (D9): an auth describe stating a retired number (the old request-header item among them: an auth
/// instance states D_CARRIER only) is refused, never read as what it once meant.
pub fn refuse_retired(describe: Records<'_>) -> Result<(), RecErr> {
    for rec in describe {
        let rec = rec?;
        if abi::RETIRED_TAGS.contains(&rec.tag) {
            return Err(RecErr::Unknown(rec.tag));
        }
    }
    Ok(())
}

/// D_CHALLENGE? (1.6 growth, E01): the `WWW-Authenticate` text the image states for a 401 on a route its instance
/// is bound to. At most one, and only text `challenge_ok` accepts (1..=256 bytes, brace words `{public_url}` and
/// `{mount}` only): anything else is a describe the loader refuses.
pub fn decode_challenge(describe: Records<'_>) -> Result<Option<Box<str>>, RecErr> {
    let mut stated: Option<Box<str>> = None;
    for rec in describe {
        let rec = rec?;
        if rec.tag != t::D_CHALLENGE {
            continue;
        }
        let text = rec.text()?;
        if stated.is_some() || !abi::challenge_ok(text) {
            return Err(RecErr::Size);
        }
        stated = Some(Box::from(text));
    }
    Ok(stated)
}

/// D_RESPONDER? (1.6 growth, A4): the method bits (route vocabulary) on which this responder image may answer
/// RSP_STATUS. At most one item, a non-zero mask of known method bits, and a responder states
/// and no D_CARRIER (it never sees a credential and core strips nothing for it): anything else is a describe the
/// loader refuses. `method_any` is the mask of every known method bit (core's route vocabulary).
pub fn decode_responder(describe: Records<'_>, method_any: u32) -> Result<Option<u32>, RecErr> {
    let mut stated: Option<u32> = None;
    let mut reads_credentials = false;
    for rec in describe {
        let rec = rec?;
        match rec.tag {
            t::D_CARRIER => reads_credentials = true,
            t::D_RESPONDER => {
                let mask = rec.pod::<MaskRec>()?.mask;
                let methods = u32::try_from(mask).map_err(|_| RecErr::Size)?;
                if stated.is_some() || methods == 0 || methods & !method_any != 0 {
                    return Err(RecErr::Size);
                }
                stated = Some(methods);
            }
            _ => {}
        }
    }
    if stated.is_some() && reads_credentials {
        return Err(RecErr::Size);
    }
    Ok(stated)
}

/// The most D_CARRIER items one image states (busbar-plugin-sdk auth `D_CARRIER`: at most 16).
pub const MAX_CARRIERS: usize = 16;

/// D_CARRIER* (1.6 growth, E01): CarrierRec { place CF_HEADER | CF_QUERY | CF_COOKIE, flags CF_PROOF? } + nested
/// DC_FIELD (lowercase `[a-z0-9_-]{1,128}`, exactly one, first) and DC_SCHEME? (`[A-Za-z0-9._-]{1,32}`). At most
/// 16, one per (place, field). Any other shape is a describe the loader refuses.
pub fn decode_carriers(describe: Records<'_>) -> Result<Box<[DeclaredCarrier]>, RecErr> {
    let mut out: Vec<DeclaredCarrier> = Vec::new();
    for rec in describe {
        let rec = rec?;
        if rec.tag != t::D_CARRIER {
            continue;
        }
        let (head, nested) = rec.pod_tail::<abi::CarrierRec>()?;
        let carrier = decode_carrier(&head, &mut Records::new(nested))?;
        if out.len() == MAX_CARRIERS
            || out
                .iter()
                .any(|c| c.place == carrier.place && c.field == carrier.field)
        {
            return Err(RecErr::Size);
        }
        out.push(carrier);
    }
    Ok(out.into())
}

/// THE AUTH KIND'S CARRIER GRAMMAR, one function: a `CarrierRec` head and the nested records after it,
/// DC_FIELD (lowercase `[a-z0-9_-]{1,128}`, exactly one, first) and DC_SCHEME? (`[A-Za-z0-9._-]{1,32}`), and
/// nothing else. Read for an auth image's D_CARRIER and, after its protocol word, for a plane's
/// D_PROTOCOL_CALLER_CARRIER alike.
///
/// # Errors
/// Any other shape.
pub fn decode_carrier(
    head: &abi::CarrierRec,
    inner: &mut Records<'_>,
) -> Result<DeclaredCarrier, RecErr> {
    let place = match head.place {
        abi::CF_HEADER => CarrierPlace::Header,
        abi::CF_QUERY => CarrierPlace::Query,
        abi::CF_COOKIE => CarrierPlace::Cookie,
        _ => return Err(RecErr::Reserved),
    };
    if head.flags & !abi::CF_PROOF != 0 {
        return Err(RecErr::Reserved);
    }
    let field = match inner.next() {
        Some(Ok(r)) if r.tag == t::DC_FIELD => r.text()?,
        Some(Err(e)) => return Err(e),
        _ => return Err(RecErr::Truncated),
    };
    let field_ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
    if !(1..=128).contains(&field.len()) || !field.bytes().all(field_ok) {
        return Err(RecErr::Size);
    }
    let scheme = match inner.next() {
        None => None,
        Some(Ok(r)) if r.tag == t::DC_SCHEME => {
            let word = r.text()?;
            let word_ok = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-';
            if !(1..=32).contains(&word.len()) || !word.bytes().all(word_ok) {
                return Err(RecErr::Size);
            }
            Some(Box::from(word))
        }
        Some(Ok(r)) => return Err(RecErr::Unknown(r.tag)),
        Some(Err(e)) => return Err(e),
    };
    if let Some(extra) = inner.next() {
        return Err(extra.map_or_else(|e| e, |r| RecErr::Unknown(r.tag)));
    }
    Ok(DeclaredCarrier {
        place,
        field: Box::from(field),
        scheme,
        proof: head.flags & abi::CF_PROOF != 0,
    })
}

/// D_BODY_MAX (auth 3.0): the most body bytes the image's credential covers. At most one, a Pod
/// `U64Rec`, and only from an image whose facts hold FB_NEEDS_BODY: a bound stated by an image that
/// is never handed the body, or stated twice, is a describe the loader refuses (the instance does
/// not open). `None` = the image states no bound.
pub fn decode_body_max(describe: Records<'_>, facts: u64) -> Result<Option<u64>, RecErr> {
    let mut stated: Option<u64> = None;
    for rec in describe {
        let rec = rec?;
        if rec.tag != t::D_BODY_MAX {
            continue;
        }
        let bound: U64Rec = rec.pod()?;
        if stated.is_some() || facts & abi::FB_NEEDS_BODY == 0 {
            return Err(RecErr::Size);
        }
        stated = Some(bound.value);
    }
    Ok(stated)
}

/// What a login OK answer said (§8.3), by step.
pub enum LoginRead {
    Redirect {
        url: Box<str>,
        state: SecureVec,
    },
    Identity(VerifiedIdentity),
    /// COMPLETE of a caller connection (L_CONNECT): the grant blob.
    Grant(SecureVec),
}

/// A login OK answer for `step` (§8.3): BEGIN = REDIRECT then STATE; COMPLETE = GRANT for a caller connection
/// (L_CONNECT), else ID_*; CREDENTIAL = ID_*.
pub fn decode_login(step: u32, connect: bool, records: Records<'_>) -> Result<LoginRead, RecErr> {
    if step == abi::LOGIN_BEGIN {
        let mut url: Option<&str> = None;
        let mut state: Option<&[u8]> = None;
        for rec in records {
            let rec = rec?;
            match rec.tag {
                tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD => {}
                t::REDIRECT if url.is_none() => url = Some(rec.text()?),
                t::STATE if url.is_some() && state.is_none() => state = Some(rec.body),
                other => return Err(RecErr::Unknown(other)),
            }
        }
        return match (url, state) {
            (Some(url), Some(state)) => Ok(LoginRead::Redirect {
                url: Box::from(url),
                state: SecureVec::from(state),
            }),
            _ => Err(RecErr::Truncated),
        };
    }
    if step == abi::LOGIN_COMPLETE && connect {
        let mut grant: Option<&[u8]> = None;
        for rec in records {
            let rec = rec?;
            match rec.tag {
                tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD => {}
                t::GRANT if grant.is_none() => grant = Some(rec.body),
                other => return Err(RecErr::Unknown(other)),
            }
        }
        return grant
            .map(|g| LoginRead::Grant(SecureVec::from(g)))
            .ok_or(RecErr::Truncated);
    }
    decode_login_identity(records).map(LoginRead::Identity)
}

/// An outbound OK answer (§8.3): SET_HEADER*, SET_QUERY* (pair shape), GRANT_UPDATE?, FACT(F_CACHE_S)? (absent
/// = 0, already expired, §12.2 rule 5). 1.6 growth (A1): CHAIN_SEED (1..=1024 bytes) exactly once when `framed`
/// (the binding's style declared STYLE_FRAME), and never otherwise.
pub fn decode_outbound(records: Records<'_>, framed: bool) -> Result<OutboundAnswer, RecErr> {
    let mut out = OutboundAnswer {
        headers: Vec::new(),
        query: Vec::new(),
        cache_s: 0,
        grant_update: None,
        chain_seed: None,
    };
    let mut cache = false;
    for rec in records {
        let rec = rec?;
        match rec.tag {
            tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD => {}
            t::SET_HEADER => {
                let (name, value) = rec.pair()?;
                out.headers.push((Box::from(name), SecureVec::from(value)));
            }
            t::SET_QUERY => {
                let (name, value) = rec.pair()?;
                out.query.push((Box::from(name), SecureVec::from(value)));
            }
            t::GRANT_UPDATE if out.grant_update.is_none() => {
                out.grant_update = Some(SecureVec::from(rec.body));
            }
            t::CHAIN_SEED if framed && out.chain_seed.is_none() => {
                out.chain_seed = Some(chain_state(rec.body)?);
            }
            tag::FACT if !cache => {
                let f = fact_rec(rec.pod::<FactRec>()?)?;
                if f.key != abi::F_CACHE_S {
                    return Err(RecErr::Size);
                }
                out.cache_s = u32::try_from(f.value).unwrap_or(u32::MAX);
                cache = true;
            }
            other => return Err(RecErr::Unknown(other)),
        }
    }
    if framed && out.chain_seed.is_none() {
        return Err(RecErr::Truncated);
    }
    Ok(out)
}

/// A refresh OK answer (§8.3): FACT(F_NEXT_REFRESH_S)?.
pub fn decode_refresh(records: Records<'_>) -> Result<Option<u32>, RecErr> {
    let mut next: Option<u32> = None;
    for rec in records {
        let rec = rec?;
        match rec.tag {
            tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD => {}
            tag::FACT if next.is_none() => {
                let f = fact_rec(rec.pod::<FactRec>()?)?;
                if f.key != abi::F_NEXT_REFRESH_S {
                    return Err(RecErr::Size);
                }
                next = Some(u32::try_from(f.value).unwrap_or(u32::MAX));
            }
            other => return Err(RecErr::Unknown(other)),
        }
    }
    Ok(next)
}

fn fact_rec(f: FactRec) -> Result<FactRec, RecErr> {
    if f._r != 0 {
        return Err(RecErr::Reserved);
    }
    Ok(f)
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "auth_statement_tests.rs"]
mod statement_tests;

#[cfg(test)]
#[path = "auth_describe_tests.rs"]
mod describe_tests;

#[cfg(test)]
#[path = "auth_respond_tests.rs"]
mod respond_tests;

/// The identity prefix of a verify/login answer (or one core wrote): its generic ID_* records in order; a
/// malformed record ends the walk.
pub fn identity_records(recs: &[u8]) -> impl Iterator<Item = crate::records::Rec<'_>> {
    Records::new(recs).map_while(Result::ok)
}

/// The identity's ID_SUBJECT text ("" when it states none).
pub fn identity_subject(recs: &[u8]) -> &str {
    identity_records(recs)
        .find(|r| r.tag == tag::ID_SUBJECT)
        .and_then(|r| r.text().ok())
        .unwrap_or_default()
}

/// The identity's ID_GROUP texts, in order.
pub fn identity_groups(recs: &[u8]) -> impl Iterator<Item = &str> {
    identity_records(recs)
        .filter(|r| r.tag == tag::ID_GROUP)
        .filter_map(|r| r.text().ok())
}

/// The identity's ID_CLAIM pairs, in order.
pub fn identity_claims(recs: &[u8]) -> impl Iterator<Item = (&str, &[u8])> {
    identity_records(recs)
        .filter(|r| r.tag == tag::ID_CLAIM)
        .filter_map(|r| r.pair().ok())
}

/// The STRIP texts after a verify answer's identity prefix (`tail`).
pub fn answer_strip(tail: &[u8]) -> impl Iterator<Item = &str> {
    Records::new(tail)
        .map_while(Result::ok)
        .filter(|r| r.tag == t::STRIP)
        .filter_map(|r| r.text().ok())
}

/// The VF_AUDIENCE text after a verify answer's identity prefix (`tail`), if it states one.
pub fn answer_audience(tail: &[u8]) -> Option<&str> {
    Records::new(tail)
        .map_while(Result::ok)
        .filter(|r| r.tag == tag::FACT_TEXT)
        .find_map(|r| {
            let (head, value) = r.pod_tail::<FactTextRec>().ok()?;
            (head.key == abi::VF_AUDIENCE)
                .then(|| core::str::from_utf8(value).ok())
                .flatten()
        })
}

/// The bytes the identity of a core-verified ticket takes ([`write_ticket_identity`]).
pub fn ticket_identity_size(subject: &str, scope: &str) -> usize {
    crate::records::record_size(subject.len())
        .zip(crate::records::record_size(
            core::mem::size_of::<crate::records::PairRec>() + "scope".len() + scope.len(),
        ))
        .and_then(|(a, b)| a.checked_add(b))
        .unwrap_or(0)
}

/// The identity of a ticket core verified (§12.11): ID_SUBJECT = the ticket subject, ID_CLAIM `scope`.
pub fn write_ticket_identity(w: &mut impl Writer, subject: &str, scope: &str) -> Result<(), Full> {
    w.put_text(tag::ID_SUBJECT, subject)
        .and_then(|()| w.put_pair(tag::ID_CLAIM, "scope", scope.as_bytes()))
}

/// The identity of a principal core verified outside the auth chain: one ID_SUBJECT record.
pub fn write_subject_identity(w: &mut impl Writer, subject: &str) -> Result<(), Full> {
    w.put_text(tag::ID_SUBJECT, subject)
}
