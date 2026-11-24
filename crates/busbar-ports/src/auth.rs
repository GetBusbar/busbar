// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth port (IF §11.3) and `IssuedShape` (IF §12.8: it lives in plugin-loader and the kernel re-exports
//! it). `Identity` keeps the verified answer as record bytes and reads them lazily.

use std::ops::ControlFlow;
use std::sync::Arc;

use busbar_contract::secure::SecureVec;
use busbar_plugin_abi::auth::{self as abi, tag as t};
use busbar_plugin_abi::host_side::caller::BoxFut;
use busbar_plugin_abi::records::{
    record_size, tag, FactRec, FactTextRec, Fixed, Full, PairRec, Rec, RecErr, Records, U64Rec,
    Writer,
};
use busbar_plugin_abi::types::Pair;

use crate::{CallCx, PortError};

// W0-ABI: the IF types the secret bytes of `LoginAnswer` and `OutboundAnswer` as `zeroize::Zeroizing<Vec<u8>>`;
// the workspace bans `Zeroizing` crate-wide (clippy-crate-wide/clippy.toml, owner 2026-11-14), so the stub uses
// its named replacement `busbar_contract::secure::SecureVec`.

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

/// The verified answer, kept as its record bytes: two allocations per uncached verify (the record block, sized
/// by the answer and wiped on drop, and the Arc that shares it; C-ALLOC counts them), none on a
/// verdict-cache hit (this is the cache value; round 23: the kernel `VerdictCache`, §12.28, rules 1-6). `identity_records()` is passed unchanged as
/// `PlaneIn::identity` and into hook views (generic ID_* tags, so no re-encode).
#[derive(Clone)]
pub struct Identity {
    recs: Arc<SecureVec>,
    id_len: u32,
    cache_s: Option<u32>,
    expires_at_s: Option<u64>,
    replay: Option<(Arc<SecureVec>, u64)>,
    /// VF_BOUND: the instance stated the credential sender-constrained with its proof verified.
    bound: bool,
    /// VF_LIVE_UNTIL: seconds since the epoch until which the verdict stands.
    live_until_s: Option<u64>,
}

/// The longest VF_AUDIENCE text a verify answer may state (busbar-plugin-abi auth `VF_AUDIENCE`: ≤ 512 bytes).
const VF_AUDIENCE_MAX: usize = 512;

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("identity_bytes", &self.id_len)
            .field("has_replay", &self.replay.is_some())
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// The contiguous ID_SUBJECT, ID_GROUP*, ID_CLAIM* prefix (the adapter validates it is first and contiguous).
    pub fn identity_records(&self) -> &[u8] {
        // `id_len` is the length of the prefix the decoder wrote, so it is always inside `recs`.
        self.recs.get(..self.id_len as usize).unwrap_or_default()
    }

    /// Lazy typed accessors over the same bytes (policy, audit). No allocation.
    pub fn subject(&self) -> &str {
        self.prefix()
            .find(|r| r.tag == tag::ID_SUBJECT)
            .and_then(|r| r.text().ok())
            .unwrap_or_default()
    }

    pub fn groups(&self) -> impl Iterator<Item = &str> {
        self.prefix()
            .filter(|r| r.tag == tag::ID_GROUP)
            .filter_map(|r| r.text().ok())
    }

    pub fn claims(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.prefix()
            .filter(|r| r.tag == tag::ID_CLAIM)
            .filter_map(|r| r.pair().ok())
    }

    pub fn strip(&self) -> impl Iterator<Item = &str> {
        let tail = self.recs.get(self.id_len as usize..).unwrap_or_default();
        Records::new(tail)
            .map_while(Result::ok)
            .filter(|r| r.tag == t::STRIP)
            .filter_map(|r| r.text().ok())
    }

    /// None when the answer carried REPLAY (never verdict-cached), else F_CACHE_S.
    pub fn cache_s(&self) -> Option<u32> {
        if self.replay.is_some() {
            return None;
        }
        self.cache_s
    }

    pub fn expires_at_s(&self) -> Option<u64> {
        self.expires_at_s
    }

    /// VF_AUDIENCE: the opaque audience the verifying instance stated the credential is bound to (`None` = bound
    /// to none). Read lazily from the kept FACT_TEXT frame; core compares it as text, never parses it.
    pub fn audience(&self) -> Option<&str> {
        let tail = self.recs.get(self.id_len as usize..).unwrap_or_default();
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

    /// VF_BOUND: the instance stated the credential sender-constrained and its proof verified.
    pub fn bound(&self) -> bool {
        self.bound
    }

    /// VF_LIVE_UNTIL: the instant (seconds since the epoch) until which the verdict stands; `None` = no limit
    /// stated. The verdict cache never serves this identity at or past it.
    pub fn live_until_s(&self) -> Option<u64> {
        self.live_until_s
    }

    /// The raw REPLAY claim (key, ttl_s); kernel policy runs before its atomic claim.
    pub fn replay(&self) -> Option<(&[u8], u64)> {
        self.replay.as_ref().map(|(key, ttl_s)| (&key[..], *ttl_s))
    }

    /// Built by core for a verified ticket (§12.11): ID_SUBJECT = the ticket subject, ID_CLAIM `scope`. The two
    /// records are written once, into the buffer they live in, sized exactly.
    pub fn from_ticket(subject: &str, scope: &str) -> Identity {
        let room = record_size(subject.len())
            .zip(record_size(
                size_of::<PairRec>() + "scope".len() + scope.len(),
            ))
            .and_then(|(a, b)| a.checked_add(b))
            .unwrap_or(0);
        Self::written(room, |w| {
            w.put_text(tag::ID_SUBJECT, subject)
                .and_then(|()| w.put_pair(tag::ID_CLAIM, "scope", scope.as_bytes()))
        })
    }

    /// Built by core for a principal it verified outside the auth chain (a key, the chain's principal, a carrier's,
    /// recovery work): one ID_SUBJECT record, written once into the buffer it lives in. Called once per request
    /// that is served as that principal; shared by count from there.
    pub fn of_subject(subject: &str) -> Identity {
        Self::written(16 + subject.len(), |w| w.put_text(tag::ID_SUBJECT, subject))
    }

    /// An identity whose records `write` puts into `room` zeroed bytes (the image interface's `Fixed` writer:
    /// nothing grows, nothing is copied); the unwritten rest is wiped and dropped.
    fn written(room: usize, write: impl FnOnce(&mut Fixed<'_>) -> Result<(), Full>) -> Identity {
        let mut recs = SecureVec::zeroed(room);
        let mut w = Fixed::new(&mut recs[..]);
        let fits = write(&mut w);
        debug_assert!(fits.is_ok(), "an identity fits its room");
        let len = w.len();
        recs.truncate(len);
        Identity {
            recs: Arc::new(recs),
            id_len: u32::try_from(len).unwrap_or(0),
            cache_s: None,
            expires_at_s: None,
            replay: None,
            bound: false,
            live_until_s: None,
        }
    }

    /// The identity prefix as records.
    fn prefix(&self) -> impl Iterator<Item = Rec<'_>> {
        Records::new(self.identity_records()).map_while(Result::ok)
    }
}

/// The longest REPLAY claim key (§8.3 ReplayRec) and the ttl clamp core applies to it.
const REPLAY_KEY_MAX: usize = 256;
const REPLAY_TTL_S: core::ops::RangeInclusive<u64> = 1..=86_400;

/// What one OK verify / verify_io answer said (§8.3): an identity (with or without a REPLAY claim the adapter
/// still has to win), or ISSUED_WANTED with the credential id core is asked to look up.
#[derive(Debug)]
pub enum VerifyOk {
    Identity(Identity),
    IssuedWanted(Box<str>),
}

/// Decodes an OK verify / verify_io answer (§8.3). Identity: ID_SUBJECT first and exactly once, then ID_GROUP*
/// and ID_CLAIM* (in any order between them, but contiguous: no ID_* after the first non-ID record), then STRIP*,
/// FACT(F_CACHE_S)?, FACT(F_EXPIRES_AT_S)?, the verdict facts FACT_TEXT(VF_AUDIENCE)?, FACT(VF_BOUND = 1)?,
/// FACT(VF_LIVE_UNTIL)?, REPLAY? in any order. ISSUED_WANTED stands alone. Generic METRIC
/// records are skipped (they are decoded once, by `decode_metrics`). Every other shape is RecErr, which the
/// adapter turns into a FAULT (BadRecords / UnknownTag).
pub fn decode_verify_ok(mut records: Records<'_>) -> Result<VerifyOk, RecErr> {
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
    let mut replay: Option<(Arc<SecureVec>, u64)> = None;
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
        if rec.tag == tag::METRIC {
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
                replay = Some((Arc::new(SecureVec::from(key)), ttl_s));
            }
            other => return Err(RecErr::Unknown(other)),
        }
        any = true;
    }
    if let Some(id) = wanted {
        return Ok(VerifyOk::IssuedWanted(Box::from(id)));
    }
    let Some(w) = w else {
        return Err(RecErr::Truncated);
    };
    let id_len = u32::try_from(id_len.unwrap_or(w.len())).map_err(|_| RecErr::Size)?;
    Ok(VerifyOk::Identity(Identity {
        recs: Arc::new(w),
        id_len,
        cache_s,
        expires_at_s,
        replay,
        bound: bound.unwrap_or(false),
        live_until_s,
    }))
}

/// Decodes the identity of an OK login answer (ID_* and ordinary METRIC records; no STRIP, FACT or REPLAY, §8.3).
pub fn decode_login_identity(records: Records<'_>) -> Result<Identity, RecErr> {
    // Check the login vocabulary before verify decoding distills numeric facts out of the
    // retained identity bytes. Metrics remain the ordinary shared answer records.
    for rec in records {
        let rec = rec?;
        match rec.tag {
            tag::ID_SUBJECT | tag::ID_GROUP | tag::ID_CLAIM | tag::METRIC => {}
            other => return Err(RecErr::Unknown(other)),
        }
    }
    match decode_verify_ok(records)? {
        VerifyOk::Identity(id) if id.recs.len() == id.id_len as usize && id.replay.is_none() => {
            Ok(id)
        }
        VerifyOk::Identity(_) => Err(RecErr::Unknown(t::STRIP)),
        VerifyOk::IssuedWanted(_) => Err(RecErr::Unknown(t::ISSUED_WANTED)),
    }
}

/// The most RSP_FIELD records one responder answer may carry, and the most name and value bytes they hold
/// together (A4 design 3, the field rule).
const RSP_FIELDS_MAX: usize = 16;
const RSP_BYTES_MAX: usize = 8 << 10;
/// The status range an RSP_STATUS may name (A4 design 3).
const RSP_STATUS_RANGE: core::ops::RangeInclusive<u32> = 200..=299;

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
            tag::METRIC => {}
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
                frames.reserve_exact(frame.len());
                frames.extend_from_slice(frame);
            }
            t::RSP_STATUS if status_allowed && status.is_none() => {
                let s = rec.pod::<busbar_plugin_abi::records::U32Rec>()?;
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

/// The raw answer of exactly one plugin verify invocation. Host policy decides subsequent steps.
#[derive(Clone, Debug)]
pub enum VerifyAnswer {
    Identity(Identity),
    /// A4: a responder image's OK answer (only ever from an image that states D_RESPONDER).
    Responded(Responded),
    NotMine,
    Refused {
        code: u32,
        text: Box<str>,
    },
    IssuedWanted(Box<str>),
    KeysStale,
}

/// Sync verification returns inline; verify_io drives exactly one plugin invocation.
pub enum Verify<'a> {
    Done(Result<VerifyAnswer, PortError>),
    Io(BoxFut<'a, Result<VerifyAnswer, PortError>>),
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

pub enum LoginAnswer {
    Redirect {
        url: Box<str>,
        state: SecureVec,
    },
    Identity(Identity),
    /// COMPLETE of a caller connection (L_CONNECT): the grant blob core keeps (§12.12).
    Grant(SecureVec),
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

pub trait AuthPort: Send + Sync + 'static {
    fn facts(&self) -> u64;
    fn cred_headers(&self) -> &[Box<str>];
    /// 1.6 growth (E01): D_CHALLENGE, the `WWW-Authenticate` text core sends on a 401 for a route this instance is
    /// bound to (`{public_url}` and `{mount}` are substituted by core at mount). `None` = the image states none.
    fn challenge(&self) -> Option<&str> {
        None
    }
    /// 1.6 growth (E01): D_CARRIER*, the credential carriers this instance reads. Empty = the image states none
    /// (`cred_headers` lists the field names of these carriers; there is no other source).
    fn carriers(&self) -> &[DeclaredCarrier] {
        &[]
    }
    /// 1.6 growth (A4): D_RESPONDER, the method bits (route vocabulary) on which this responder image may answer
    /// RSP_STATUS. `Some` marks the instance a responder: it runs before every verifier, never identifies and is
    /// never verdict-cached; its OK verify answer is `VerifyAnswer::Responded`. `None` = a verifier.
    fn responder(&self) -> Option<u32> {
        None
    }
    /// D_BODY_MAX, if declared: the most body bytes this image's credential covers (auth 3.0; only
    /// an image that declares FB_NEEDS_BODY may state one). `None` = the image states no bound: it
    /// verifies no route whose body must be read before its caller is judged, so a signed route
    /// it would judge is left unmounted. A port that does not answer states none.
    fn body_max(&self) -> Option<u64> {
        None
    }
    /// D_ISSUED_KIND, if declared.
    fn issued_kind(&self) -> Option<&str>;
    fn verify<'a>(&'a self, cx: CallCx, req: &AuthIn<'_>, issued: Option<&[u8]>) -> Verify<'a>;
    fn login<'a>(
        &'a self,
        cx: CallCx,
        step: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>>;
    fn outbound<'a>(
        &'a self,
        cx: CallCx,
        req: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>>;
    fn refresh<'a>(&'a self, cx: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>>;
    /// Round 29 (FB_PROVISION only; otherwise `Err(Refused { code: R_UNSUPPORTED, .. })` without a call). `req` is the request
    /// K8 routed from `/provision/<instance>/*` after its own client check (§12.29); headers already stripped.
    fn serve<'a>(
        &'a self,
        cx: CallCx,
        req: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>>;
    /// 1.6 growth (A1, `M_FRAME`, a STYLE_FRAME binding only): wrap one message of a held stream. A port that
    /// does not declare the method answers `NotDeclared` without a call. A malformed answer (an unknown tag, a
    /// missing or out-of-bounds FR_OUT or FR_CHAIN_NEXT) is a FAULT (`codec::auth::decode_frame`).
    fn frame<'a>(
        &'a self,
        cx: CallCx,
        req: &'a FrameIn<'a>,
    ) -> BoxFut<'a, Result<FrameOut, PortError>> {
        let _ = (cx, req);
        Box::pin(core::future::ready(Err(PortError::Call(
            busbar_plugin_abi::fail::CallError::NotDeclared,
        ))))
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_abi::records::Reply;

    fn replay_identity() -> Identity {
        let mut reply = Reply::new();
        reply
            .put_text(tag::ID_SUBJECT, "identity-private-canary")
            .unwrap();
        reply
            .put_pair(tag::ID_CLAIM, "claim", b"claim-private-canary")
            .unwrap();
        reply
            .put_pod_tail(t::REPLAY, &U64Rec { value: 10 }, b"replay-private-canary")
            .unwrap();
        identity(&reply)
    }

    #[test]
    fn native_identity_nested_debug_redacts_records_and_replay() {
        let answer = VerifyOk::Identity(replay_identity());
        let debug = format!("{answer:?}");
        for canary in [
            "identity-private-canary",
            "claim-private-canary",
            "replay-private-canary",
        ] {
            assert!(!debug.contains(canary));
            let bytes = canary
                .bytes()
                .map(|byte| byte.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            assert!(
                !debug.contains(&bytes),
                "Debug exposed credential-bearing record bytes"
            );
        }
    }

    #[test]
    fn native_identity_shares_secure_backing_until_last_owner_drops() {
        let first = replay_identity();
        let follower = first.clone();
        assert!(Arc::ptr_eq(&first.recs, &follower.recs));
        assert_eq!(
            first.replay().unwrap().0.as_ptr(),
            follower.replay().unwrap().0.as_ptr()
        );
        let before = busbar_contract::secure::wipe_counts().1;
        drop(first);
        assert_eq!(busbar_contract::secure::wipe_counts().1, before);
        assert_eq!(follower.subject(), "identity-private-canary");
        assert_eq!(follower.replay().unwrap().0, b"replay-private-canary");
        drop(follower);
        assert_eq!(busbar_contract::secure::wipe_counts().1, before + 2);
    }

    #[test]
    fn native_identity_decode_failure_releases_replay_custody() {
        let mut reply = Reply::new();
        reply.put_text(tag::ID_SUBJECT, "subject").unwrap();
        reply
            .put_pod_tail(t::REPLAY, &U64Rec { value: 10 }, b"failed-replay-canary")
            .unwrap();
        reply
            .put_text(tag::ID_GROUP, "invalid-after-replay")
            .unwrap();
        let before = busbar_contract::secure::wipe_counts().1;
        assert!(decode_verify_ok(Records::new(reply.as_bytes())).is_err());
        // The replay key and the identity block it was decoded beside: both wiped as they drop.
        assert_eq!(busbar_contract::secure::wipe_counts().1, before + 2);
    }

    #[test]
    fn native_ticket_identity_releases_secure_records() {
        let identity = Identity::from_ticket("private-ticket-subject", "scope");
        let before = busbar_contract::secure::wipe_counts().1;
        drop(identity);
        assert_eq!(busbar_contract::secure::wipe_counts().1, before + 1);
    }

    fn identity(w: &Reply) -> Identity {
        match decode_verify_ok(Records::new(w.as_bytes())).unwrap() {
            VerifyOk::Identity(id) => id,
            VerifyOk::IssuedWanted(id) => panic!("wanted {id}"),
        }
    }

    fn err(w: &Reply) -> RecErr {
        decode_verify_ok(Records::new(w.as_bytes())).unwrap_err()
    }

    #[test]
    fn an_identity_answer_reads_lazily_from_its_record_bytes() {
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada@example.com").unwrap();
        w.put_text(tag::ID_GROUP, "eng").unwrap();
        w.put_pair(tag::ID_CLAIM, "tenant", b"t1").unwrap();
        w.put_text(tag::ID_GROUP, "ops").unwrap();
        w.put_text(t::STRIP, "authorization").unwrap();
        w.put_fact(abi::F_CACHE_S, 120).unwrap();
        w.put_fact(abi::F_EXPIRES_AT_S, 1_700_000_600).unwrap();
        w.put_text(t::STRIP, "x-api-key").unwrap();
        w.put_metric(1, 1, 1.0, &[]).unwrap();
        let id = identity(&w);
        assert_eq!(id.subject(), "ada@example.com");
        assert_eq!(id.groups().collect::<Vec<_>>(), ["eng", "ops"]);
        assert_eq!(id.claims().collect::<Vec<_>>(), [("tenant", &b"t1"[..])]);
        assert_eq!(
            id.strip().collect::<Vec<_>>(),
            ["authorization", "x-api-key"]
        );
        assert_eq!(id.cache_s(), Some(120));
        assert_eq!(id.expires_at_s(), Some(1_700_000_600));
        assert_eq!(id.replay(), None);

        // identity_records() is exactly the ID_* prefix, passed unchanged to planes and hooks.
        let tags: Vec<u16> = Records::new(id.identity_records())
            .map(|r| r.unwrap().tag)
            .collect();
        assert_eq!(
            tags,
            [tag::ID_SUBJECT, tag::ID_GROUP, tag::ID_CLAIM, tag::ID_GROUP]
        );
    }

    #[test]
    fn the_identity_prefix_is_first_and_contiguous() {
        // ID_GROUP before ID_SUBJECT.
        let mut w = Reply::new();
        w.put_text(tag::ID_GROUP, "eng").unwrap();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(tag::ID_GROUP));
        // An ID_* record after STRIP.
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_text(t::STRIP, "authorization").unwrap();
        w.put_text(tag::ID_GROUP, "eng").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(tag::ID_GROUP));
        // Two subjects.
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_text(tag::ID_SUBJECT, "eve").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(tag::ID_SUBJECT));
        // No subject at all.
        assert_eq!(err(&Reply::new()), RecErr::Truncated);
        // A fact key the verify answer does not carry.
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_fact(abi::F_NEXT_REFRESH_S, 1).unwrap();
        assert_eq!(err(&w), RecErr::Size);
    }

    #[test]
    fn the_verdict_facts_of_a_verify_answer_are_accepted_and_read() {
        // E01 (NEEDS ARCH-E02 309): a plugin stating VF_AUDIENCE / VF_BOUND / VF_LIVE_UNTIL is not a FAULT.
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_text(t::STRIP, "authorization").unwrap();
        w.put_fact_text(abi::VF_AUDIENCE, "https://api.example.com/tools")
            .unwrap();
        w.put_fact(abi::VF_BOUND, 1).unwrap();
        w.put_fact(abi::VF_LIVE_UNTIL, 1_700_000_900).unwrap();
        w.put_fact(abi::F_CACHE_S, 60).unwrap();
        let id = identity(&w);
        assert_eq!(id.audience(), Some("https://api.example.com/tools"));
        assert!(id.bound());
        assert_eq!(id.live_until_s(), Some(1_700_000_900));
        assert_eq!(id.strip().collect::<Vec<_>>(), ["authorization"]);
        assert_eq!(id.cache_s(), Some(60));
        // The facts stay out of the identity prefix planes and hooks receive.
        let tags: Vec<u16> = Records::new(id.identity_records())
            .map(|r| r.unwrap().tag)
            .collect();
        assert_eq!(tags, [tag::ID_SUBJECT]);

        // An answer stating none is bound to no audience, not sender-constrained, with no stated standing.
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        let id = identity(&w);
        assert_eq!(id.audience(), None);
        assert!(!id.bound());
        assert_eq!(id.live_until_s(), None);
        assert_eq!(
            Identity::of_subject("ada").audience(),
            None,
            "a core-built identity states no audience"
        );
    }

    #[test]
    fn a_malformed_verdict_fact_is_a_fault() {
        let subject = || {
            let mut w = Reply::new();
            w.put_text(tag::ID_SUBJECT, "ada").unwrap();
            w
        };
        // VF_BOUND is FACT 1, nothing else.
        let mut w = subject();
        w.put_fact(abi::VF_BOUND, 0).unwrap();
        assert_eq!(err(&w), RecErr::Size);
        // Each fact at most once.
        let mut w = subject();
        w.put_fact(abi::VF_LIVE_UNTIL, 1).unwrap();
        w.put_fact(abi::VF_LIVE_UNTIL, 2).unwrap();
        assert_eq!(err(&w), RecErr::Size);
        let mut w = subject();
        w.put_fact_text(abi::VF_AUDIENCE, "a").unwrap();
        w.put_fact_text(abi::VF_AUDIENCE, "b").unwrap();
        assert_eq!(err(&w), RecErr::Size);
        // The audience is 1..=512 bytes of text.
        let mut w = subject();
        w.put_fact_text(abi::VF_AUDIENCE, "").unwrap();
        assert_eq!(err(&w), RecErr::Size);
        let mut w = subject();
        w.put_fact_text(abi::VF_AUDIENCE, &"a".repeat(VF_AUDIENCE_MAX + 1))
            .unwrap();
        assert_eq!(err(&w), RecErr::Size);
        // A text fact key the verify answer does not carry.
        let mut w = subject();
        w.put_fact_text(abi::F_CACHE_S, "60").unwrap();
        assert_eq!(err(&w), RecErr::Size);
        // Facts follow the subject.
        let mut w = Reply::new();
        w.put_fact_text(abi::VF_AUDIENCE, "a").unwrap();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(tag::FACT_TEXT));
    }

    #[test]
    fn a_replay_answer_is_never_cached_and_its_claim_is_bounded() {
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "hook").unwrap();
        w.put_fact(abi::F_CACHE_S, 300).unwrap();
        w.put_pod_tail(t::REPLAY, &U64Rec { value: 0 }, b"standard-webhooks/1/abc")
            .unwrap();
        let id = identity(&w);
        assert_eq!(id.cache_s(), None);
        assert_eq!(id.replay(), Some((&b"standard-webhooks/1/abc"[..], 1)));

        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "hook").unwrap();
        w.put_pod_tail(t::REPLAY, &U64Rec { value: u64::MAX }, b"k")
            .unwrap();
        assert_eq!(identity(&w).replay(), Some((&b"k"[..], 86_400)));

        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "hook").unwrap();
        w.put_pod_tail(
            t::REPLAY,
            &U64Rec { value: 10 },
            &[b'k'; REPLAY_KEY_MAX + 1],
        )
        .unwrap();
        assert_eq!(err(&w), RecErr::Size);
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "hook").unwrap();
        w.put_pod_tail(t::REPLAY, &U64Rec { value: 10 }, b"")
            .unwrap();
        assert_eq!(err(&w), RecErr::Size);
    }

    #[test]
    fn issued_wanted_stands_alone() {
        let mut w = Reply::new();
        w.put_text(t::ISSUED_WANTED, "AKIAEXAMPLE").unwrap();
        match decode_verify_ok(Records::new(w.as_bytes())).unwrap() {
            VerifyOk::IssuedWanted(id) => assert_eq!(&*id, "AKIAEXAMPLE"),
            VerifyOk::Identity(_) => panic!("not ISSUED_WANTED"),
        }
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(tag::ID_SUBJECT));
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_text(t::ISSUED_WANTED, "AKIAEXAMPLE").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(t::ISSUED_WANTED));
    }

    #[test]
    fn a_ticket_identity_is_its_subject_and_scope() {
        let id = Identity::from_ticket("svc-browser", "realtime");
        assert_eq!(id.subject(), "svc-browser");
        assert_eq!(
            id.claims().collect::<Vec<_>>(),
            [("scope", &b"realtime"[..])]
        );
        assert_eq!(id.groups().count(), 0);
        assert_eq!(id.strip().count(), 0);
        assert_eq!(
            (id.cache_s(), id.expires_at_s(), id.replay()),
            (None, None, None)
        );
        assert_eq!(id.identity_records().len(), {
            let mut w = Reply::new();
            w.put_text(tag::ID_SUBJECT, "svc-browser").unwrap();
            w.put_pair(tag::ID_CLAIM, "scope", b"realtime").unwrap();
            w.len()
        });
    }

    #[test]
    fn a_login_identity_carries_no_strip_and_no_replay() {
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        assert_eq!(
            decode_login_identity(Records::new(w.as_bytes()))
                .unwrap()
                .subject(),
            "ada"
        );
        w.put_text(t::STRIP, "authorization").unwrap();
        assert!(decode_login_identity(Records::new(w.as_bytes())).is_err());
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_pod_tail(t::REPLAY, &U64Rec { value: 5 }, b"k")
            .unwrap();
        assert!(decode_login_identity(Records::new(w.as_bytes())).is_err());
        let mut w = Reply::new();
        w.put_text(t::ISSUED_WANTED, "id").unwrap();
        assert!(decode_login_identity(Records::new(w.as_bytes())).is_err());
    }

    #[test]
    fn login_identity_accepts_identity_records_and_ordinary_metrics() {
        let mut reply = Reply::new();
        reply.put_metric(1, 1, 1.0, &[]).unwrap();
        reply.put_text(tag::ID_SUBJECT, "ada").unwrap();
        reply.put_text(tag::ID_GROUP, "eng").unwrap();
        reply.put_metric(1, 1, 2.0, &[]).unwrap();
        reply.put_pair(tag::ID_CLAIM, "tenant", b"t1").unwrap();
        let id = decode_login_identity(Records::new(reply.as_bytes())).unwrap();
        assert_eq!(id.subject(), "ada");
        assert_eq!(id.groups().collect::<Vec<_>>(), ["eng"]);
        assert_eq!(id.claims().collect::<Vec<_>>(), [("tenant", &b"t1"[..])]);
        assert_eq!(id.cache_s(), None);
        assert_eq!(id.expires_at_s(), None);
    }

    #[test]
    fn login_identity_classifies_verify_numeric_facts_before_distillation() {
        for (key, value) in [
            (abi::F_CACHE_S, 60),
            (abi::F_EXPIRES_AT_S, 1_700_000_600),
            (abi::VF_BOUND, 1),
            (abi::VF_LIVE_UNTIL, 1_700_000_600),
        ] {
            let mut reply = Reply::new();
            reply.put_text(tag::ID_SUBJECT, "ada").unwrap();
            reply.put_fact(key, value).unwrap();
            assert_eq!(
                decode_login_identity(Records::new(reply.as_bytes())).unwrap_err(),
                RecErr::Unknown(tag::FACT),
            );
        }
    }

    #[test]
    fn identity_storage_depends_on_retained_frames_for_verify_and_login() {
        let mut reply = Reply::new();
        reply.put_text(tag::ID_SUBJECT, "ada").unwrap();
        let retained = reply.len();
        for _ in 0..32 {
            reply.put_metric(1, 1, 1.0, &[]).unwrap();
        }
        let verified = identity(&reply);
        let logged_in = decode_login_identity(Records::new(reply.as_bytes())).unwrap();
        for id in [verified, logged_in] {
            assert_eq!(id.subject(), "ada");
            assert_eq!(id.recs.len(), retained);
            assert!(id.recs.capacity() < reply.len());
        }
    }

    /// What the base commit built for a ticket and for a subject: a growing `Reply`, then its bytes.
    fn replied(subject: &str, scope: Option<&str>) -> Vec<u8> {
        let mut w = Reply::with_capacity(32 + subject.len());
        w.put_text(tag::ID_SUBJECT, subject).unwrap();
        if let Some(scope) = scope {
            w.put_pair(tag::ID_CLAIM, "scope", scope.as_bytes())
                .unwrap();
        }
        w.as_bytes().to_vec()
    }

    #[test]
    fn an_identity_written_in_place_has_the_bytes_the_reply_built() {
        let long = "s".repeat(300);
        for subject in ["", "alice", long.as_str()] {
            assert_eq!(
                Identity::of_subject(subject).identity_records(),
                replied(subject, None).as_slice(),
                "subject of {} bytes",
                subject.len()
            );
            assert_eq!(Identity::of_subject(subject).subject(), subject);
        }
        for (subject, scope) in [
            ("svc-browser", "realtime"),
            ("s", ""),
            (long.as_str(), "a-longer-scope-1"),
        ] {
            let id = Identity::from_ticket(subject, scope);
            assert_eq!(
                id.identity_records(),
                replied(subject, Some(scope)).as_slice(),
                "ticket {} bytes, scope {scope:?}",
                subject.len()
            );
        }
    }
}

/// A4 design 6: the responder answer decoder and its field rule.
#[cfg(test)]
mod respond_tests {
    use super::*;
    use busbar_plugin_abi::records::{Reply, U32Rec};

    fn status(w: &mut Reply, value: u32) {
        w.put_pod(t::RSP_STATUS, &U32Rec { value, _r: 0 }).unwrap();
    }

    fn decoded(w: &Reply, status_allowed: bool) -> Result<Responded, RecErr> {
        decode_respond_ok(Records::new(w.as_bytes()), status_allowed)
    }

    #[test]
    fn a_responder_answer_keeps_its_fields_in_order_and_its_status() {
        let mut w = Reply::new();
        w.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
        w.put_pair(
            t::RSP_FIELD,
            "access-control-allow-origin",
            b"https://app.example",
        )
        .unwrap();
        status(&mut w, 204);
        let r = decoded(&w, true).unwrap();
        assert_eq!(r.status(), Some(204));
        let fields: Vec<_> = r.fields().collect();
        assert_eq!(
            fields,
            [
                ("vary", &b"origin"[..]),
                ("access-control-allow-origin", &b"https://app.example"[..]),
            ]
        );
    }

    #[test]
    fn a_responder_may_answer_fields_only_or_nothing() {
        let mut w = Reply::new();
        w.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
        let r = decoded(&w, false).unwrap();
        assert_eq!(r.status(), None);
        assert_eq!(r.fields().count(), 1);
        let empty = decoded(&Reply::new(), false).unwrap();
        assert_eq!((empty.status(), empty.fields().count()), (None, 0));
    }

    #[test]
    fn every_forbidden_field_name_is_refused() {
        for name in RSP_FORBIDDEN.iter().copied().chain([
            "proxy-authorization",
            "proxy-authenticate",
            ":status",
            "",
        ]) {
            let mut w = Reply::new();
            w.put_pair(t::RSP_FIELD, name, b"x").unwrap();
            assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size, "{name:?}");
        }
    }

    #[test]
    fn a_field_name_must_be_a_lowercase_token() {
        for name in ["Vary", "access control", "x\u{e9}", "a,b", "a:b"] {
            let mut w = Reply::new();
            w.put_pair(t::RSP_FIELD, name, b"x").unwrap();
            assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size, "{name:?}");
        }
    }

    #[test]
    fn a_field_value_with_cr_lf_or_nul_is_refused() {
        for value in [&b"a\rb"[..], b"a\nb", b"a\0b", b"origin\r\nset-cookie: x"] {
            let mut w = Reply::new();
            w.put_pair(t::RSP_FIELD, "vary", value).unwrap();
            assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size);
        }
    }

    #[test]
    fn at_most_sixteen_fields_are_admitted() {
        let mut w = Reply::new();
        for _ in 0..RSP_FIELDS_MAX {
            w.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
        }
        assert_eq!(decoded(&w, true).unwrap().fields().count(), RSP_FIELDS_MAX);
        w.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
        assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size);
    }

    #[test]
    fn at_most_eight_kib_of_fields_are_admitted() {
        let name = "access-control-allow-headers";
        let fits = vec![b'a'; RSP_BYTES_MAX - name.len()];
        let mut w = Reply::new();
        w.put_pair(t::RSP_FIELD, name, &fits).unwrap();
        assert!(decoded(&w, true).is_ok());
        w.put_pair(t::RSP_FIELD, "v", b"").unwrap();
        assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size);
    }

    #[test]
    fn a_status_outside_200_to_299_is_refused() {
        for value in [0, 199, 300, 401, 599] {
            let mut w = Reply::new();
            status(&mut w, value);
            assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size, "{value}");
        }
        for value in [200, 299] {
            let mut w = Reply::new();
            status(&mut w, value);
            assert_eq!(
                decoded(&w, true).unwrap().status(),
                u16::try_from(value).ok()
            );
        }
    }

    #[test]
    fn a_status_on_a_method_outside_the_mask_or_twice_is_refused() {
        let mut w = Reply::new();
        status(&mut w, 204);
        assert_eq!(
            decoded(&w, false).unwrap_err(),
            RecErr::Unknown(t::RSP_STATUS)
        );
        status(&mut w, 204);
        assert_eq!(
            decoded(&w, true).unwrap_err(),
            RecErr::Unknown(t::RSP_STATUS)
        );
    }

    #[test]
    fn a_status_with_its_reserved_word_set_is_refused() {
        let mut w = Reply::new();
        w.put_pod(t::RSP_STATUS, &U32Rec { value: 204, _r: 1 })
            .unwrap();
        assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Reserved);
    }

    #[test]
    fn responder_field_storage_does_not_reserve_skipped_metrics() {
        let mut reply = Reply::new();
        reply.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
        for _ in 0..32 {
            reply.put_metric(1, 1, 1.0, &[]).unwrap();
        }
        let response = decoded(&reply, true).unwrap();
        assert_eq!(
            response.fields().collect::<Vec<_>>(),
            [("vary", &b"origin"[..])]
        );
        assert!(response.frames.capacity() < reply.len());
    }

    #[test]
    fn an_identity_or_verdict_record_from_a_responder_is_refused() {
        let cases: [fn(&mut Reply); 5] = [
            |w| w.put_text(tag::ID_SUBJECT, "ada").unwrap(),
            |w| w.put_text(t::STRIP, "authorization").unwrap(),
            |w| w.put_text(t::ISSUED_WANTED, "key-id").unwrap(),
            |w| {
                w.put_pod_tail(t::REPLAY, &U64Rec { value: 10 }, b"claim")
                    .unwrap()
            },
            |w| {
                w.put_pod(
                    tag::FACT,
                    &FactRec {
                        key: abi::F_CACHE_S,
                        _r: 0,
                        value: 10,
                    },
                )
                .unwrap()
            },
        ];
        for put in cases {
            let mut w = Reply::new();
            w.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
            put(&mut w);
            assert!(matches!(decoded(&w, true).unwrap_err(), RecErr::Unknown(_)));
        }
    }

    #[test]
    fn a_responder_record_from_a_verifier_is_refused() {
        let mut field = Reply::new();
        field.put_text(tag::ID_SUBJECT, "ada").unwrap();
        field.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
        assert_eq!(
            decode_verify_ok(Records::new(field.as_bytes())).unwrap_err(),
            RecErr::Unknown(t::RSP_FIELD)
        );
        let mut alone = Reply::new();
        status(&mut alone, 204);
        assert_eq!(
            decode_verify_ok(Records::new(alone.as_bytes())).unwrap_err(),
            RecErr::Unknown(t::RSP_STATUS)
        );
    }
}
