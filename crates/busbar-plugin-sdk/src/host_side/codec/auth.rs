// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side auth request encoders, describe decoders, and answer decoders.

use std::ops::ControlFlow;

use crate::auth::{self as abi, AuthReq, FrameRec, IssuedShapeRec, tag as t};
use crate::host_side::answer::Answer;
use crate::records::{
    FactRec, FactTextRec, Full, MaskRec, RecErr, Records, U32Rec, U64Rec, Writer, tag,
};
use crate::secure::SecureVec;
use crate::types::{Bytes, Pair, Slice, Str};

/// Request context passed to auth `verify` / `verify_io` (`authority` is `:authority` or `Host`).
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
    /// `nonce` is core-minted and bound to the sealed login state; plugins store any PKCE verifier inside `STATE`.
    Begin {
        return_to: &'a str,
        redirect_uri: &'a str,
        state_key: &'a str,
        nonce: &'a str,
        connect: Option<&'a str>,
        scope: Option<&'a str>,
        /// Member challenge for `STYLE_CHALLENGE` connect logins (`L_CHALLENGE`).
        challenge: Option<&'a str>,
        /// Stored caller grant bytes for `STYLE_CHALLENGE` connect logins (`L_PRIOR_GRANT`).
        prior_grant: Option<&'a [u8]>,
        /// Upstream HTTP status code alongside `L_CHALLENGE` (`L_CHALLENGE_STATUS`).
        challenge_status: Option<u16>,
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

/// Zero-copy header-line stream for outbound credential binding.
pub trait Lines: Sync {
    fn each(&self, line: &mut dyn FnMut(Pair<'_>) -> ControlFlow<()>) -> ControlFlow<()>;
}

/// Outbound request headers provided either as a pair slice or streamed in place.
#[derive(Clone, Copy)]
pub enum Head<'a> {
    Pairs(&'a [Pair<'a>]),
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

/// Outbound credential-binding request inputs (`framed` controls `CHAIN_SEED` decoding only).
pub struct UpstreamIn<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: Head<'a>,
    pub body_sha256: Option<[u8; 32]>,
    pub caller_cred: &'a [Pair<'a>],
    pub scope: Option<&'a str>,
    pub caller_grant: Option<&'a [u8]>,
    pub min_valid_s: u32,
    pub framed: bool,
    /// Upstream HTTP challenge status for `STYLE_OUTBOUND_CHALLENGE` retry (`O_CHALLENGE_STATUS`).
    pub challenge_status: Option<u16>,
    /// Upstream challenge response headers (`O_CHALLENGE*`) for `STYLE_OUTBOUND_CHALLENGE` retry.
    pub challenge_headers: &'a [Pair<'a>],
}

pub struct OutboundAnswer {
    pub headers: Vec<(Box<str>, SecureVec)>,
    pub query: Vec<(Box<str>, SecureVec)>,
    pub cache_s: u32,
    pub grant_update: Option<SecureVec>,
    pub chain_seed: Option<SecureVec>,
}

/// Inputs for one `M_FRAME` call wrapping a held-stream message.
pub struct FrameIn<'a> {
    pub chain: &'a [u8],
    pub payload: &'a [u8],
    pub last: bool,
    pub now_s: u64,
}

/// Decoded `M_FRAME` output (`out`: `FR_OUT`, `chain_next`: `FR_CHAIN_NEXT`).
pub struct FrameOut {
    pub out: SecureVec,
    pub chain_next: SecureVec,
}

/// Credential carrier location declared by `D_CARRIER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierPlace {
    Header,
    Query,
    Cookie,
}

/// Credential carrier declared by an auth image (`D_CARRIER`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredCarrier {
    pub place: CarrierPlace,
    pub field: Box<str>,
    pub scheme: Option<Box<str>>,
    pub proof: bool,
}

/// Provisioning `serve` request (`path` relative to mount, `client` from `provisioning.clients`).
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

/// Minting parameters declared via `D_ISSUED_SHAPE`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IssuedShape {
    pub id_prefix: Box<str>,
    pub id_len: usize,
    pub id_alphabet: Box<str>,
    pub secret_len: usize,
    pub secret_alphabet: Box<str>,
}

/// Builds the borrowed `AuthReq` view for sync `verify`.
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

pub const PREFIX_MAX: usize = 16;
pub const ID_LEN_MAX: usize = 128;
const SECRET_LEN: core::ops::RangeInclusive<usize> = 16..=256;

fn graphic(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_graphic())
}

fn alphabet(s: &str) -> bool {
    let mut seen = [false; 128];
    for b in s.bytes() {
        if !b.is_ascii_graphic() || core::mem::replace(&mut seen[usize::from(b)], true) {
            return false;
        }
    }
    (2..=94).contains(&s.len())
}

/// Decodes and validates a `D_ISSUED_KIND` / `D_ISSUED_SHAPE` pair from describe records.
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

/// Encodes a `verify_io` request record sequence.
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

/// Encodes a `login` (`BEGIN`, `COMPLETE`, or `CREDENTIAL`) request.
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
            challenge_status,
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
            if let Some(status) = challenge_status {
                w.put_pod(
                    t::L_CHALLENGE_STATUS,
                    &U32Rec {
                        value: u32::from(status),
                        _r: 0,
                    },
                )?;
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

/// Encodes an `outbound` request ending with `FACT(F_MIN_VALID_S)`.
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
    if let Some(status) = u.challenge_status {
        w.put_pod(
            t::O_CHALLENGE_STATUS,
            &U32Rec {
                value: u32::from(status),
                _r: 0,
            },
        )?;
    }
    for ch in u.challenge_headers {
        w.put_pair(t::O_CHALLENGE, ch.name.get(), ch.value.get())?;
    }
    w.put_fact(abi::F_MIN_VALID_S, u64::from(u.min_valid_s))
}

/// Encodes a provisioning `serve` request.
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

/// Valid byte-length range for `CHAIN_SEED`, `FR_CHAIN`, and `FR_CHAIN_NEXT`.
pub const CHAIN_STATE: core::ops::RangeInclusive<usize> = 1..=1024;
/// Maximum byte overhead `FR_OUT` may add to the input payload length.
pub const FRAME_OVERHEAD_MAX: usize = 4096;

/// Validates and copies a chain state within [`CHAIN_STATE`].
pub fn chain_state(body: &[u8]) -> Result<SecureVec, RecErr> {
    if !CHAIN_STATE.contains(&body.len()) {
        return Err(RecErr::Size);
    }
    Ok(SecureVec::from(body))
}

/// Encodes an `M_FRAME` request.
pub fn encode_frame(w: &mut impl Writer, f: &FrameIn<'_>) -> Result<(), Full> {
    let flags = if f.last { abi::FRAME_LAST } else { 0 };
    w.put_pod(t::FR_HEAD, &FrameRec { flags, _r: 0 })?;
    w.put(t::FR_CHAIN, f.chain)?;
    w.put(t::FR_PAYLOAD, f.payload)?;
    w.put_fact(abi::F_NOW_S, f.now_s)
}

/// Decodes an `M_FRAME` OK answer (`FR_OUT` and `FR_CHAIN_NEXT`, each once).
pub fn decode_frame(records: Records<'_>, payload_len: usize) -> Result<FrameOut, RecErr> {
    let mut out: Option<SecureVec> = None;
    let mut next: Option<SecureVec> = None;
    for rec in records {
        let rec = rec?;
        match rec.tag {
            tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD => {}
            t::FR_OUT if out.is_none() => {
                if rec.body.len() > payload_len.saturating_add(FRAME_OVERHEAD_MAX) {
                    return Err(RecErr::Size);
                }
                out = Some(SecureVec::from(rec.body));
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

/// Decodes a `serve` OK answer (`SV_STATUS` 200..=599, `SV_HEADER*`, `SV_BODY?`).
pub fn decode_serve(a: &Answer<'_>) -> Result<ServeOut, RecErr> {
    decode_serve_records(a.records())
}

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

/// Decodes an optional trailing `AUTHORIZATION_ENDPOINT` record from an auth `open` answer.
pub fn decode_authorization_statement<'o>(a: &Answer<'o>) -> Result<Option<&'o str>, RecErr> {
    authorization_statement(a.records())
}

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

/// Structured HTTP challenge refusal emitted by an auth verifier or post-response settlement callback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeRefusal {
    /// Refusal HTTP status (`400..=499` or `503`).
    pub status: u16,
    /// Validated response headers (`(lowercase_name, value)`).
    pub fields: Vec<(Box<str>, Vec<u8>)>,
    /// Optional bounded response body (`<= CHALLENGE_BODY_MAX`).
    pub body: Option<Vec<u8>>,
}

/// Returns whether `status` is a permitted auth challenge refusal HTTP status (`400..=499` or `503`).
#[must_use]
pub const fn challenge_status_ok(status: u32) -> bool {
    (status >= 400 && status <= 499) || status == 503
}

/// Inputs for post-response settlement (`FB_SETTLE` over `verify_io`).
pub struct SettleIn<'a> {
    pub status: u16,
    pub subject: &'a str,
    pub context: &'a [u8],
    pub headers: &'a [Pair<'a>],
    pub now_s: u64,
}

/// Encodes a post-response settlement request (`S_STATUS` discriminates settle from `verify_io`).
pub fn encode_settle(w: &mut impl Writer, s: &SettleIn<'_>) -> Result<(), Full> {
    w.put_pod(
        t::S_STATUS,
        &U32Rec {
            value: u32::from(s.status),
            _r: 0,
        },
    )?;
    if !s.subject.is_empty() {
        w.put_text(tag::ID_SUBJECT, s.subject)?;
    }
    if !s.context.is_empty() {
        w.put(t::S_CONTEXT, s.context)?;
    }
    for h in s.headers {
        w.put_pair(t::S_FIELD, h.name.get(), h.value.get())?;
    }
    w.put_fact(abi::F_NOW_S, s.now_s)
}

/// Decoded answer from a post-response settlement (`FB_SETTLE`) callback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettleRead {
    /// Settlement succeeded; attach these validated response headers onto the client response.
    Fields(Vec<(Box<str>, Vec<u8>)>),
    /// Settlement returned a fail-closed structured challenge override (e.g. HTTP 402/503).
    Challenge(ChallengeRefusal),
}

/// Decodes a `FB_SETTLE` OK answer: either `SETTLE_FIELD*` / `RSP_FIELD*` headers or a
/// structured `CHALLENGE_STATUS` + `CHALLENGE_FIELD*` + `CHALLENGE_BODY?` refusal override.
pub fn decode_settle_ok(records: Records<'_>) -> Result<SettleRead, RecErr> {
    let mut fields: Vec<(Box<str>, Vec<u8>)> = Vec::new();
    let mut challenge_status: Option<u16> = None;
    let mut challenge_body: Option<Vec<u8>> = None;
    let mut field_bytes: usize = 0;
    for rec in records {
        let rec = rec?;
        match rec.tag {
            tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD => {}
            t::CHALLENGE_STATUS if challenge_status.is_none() && fields.is_empty() => {
                let s = rec.pod::<U32Rec>()?;
                if s._r != 0 {
                    return Err(RecErr::Reserved);
                }
                if !challenge_status_ok(s.value) {
                    return Err(RecErr::Size);
                }
                challenge_status = u16::try_from(s.value).ok();
            }
            t::CHALLENGE_FIELD if challenge_status.is_some() => {
                let (name, value) = rec.pair()?;
                field_bytes = field_bytes.saturating_add(name.len() + value.len());
                if !response_field_ok(name, value)
                    || fields.len() >= abi::CHALLENGE_FIELDS_MAX
                    || field_bytes > abi::CHALLENGE_BYTES_MAX
                {
                    return Err(RecErr::Size);
                }
                fields.push((Box::from(name), value.to_vec()));
            }
            t::CHALLENGE_BODY if challenge_status.is_some() && challenge_body.is_none() => {
                if rec.body.len() > abi::CHALLENGE_BODY_MAX {
                    return Err(RecErr::Size);
                }
                challenge_body = Some(rec.body.to_vec());
            }
            t::SETTLE_FIELD | t::RSP_FIELD if challenge_status.is_none() => {
                let (name, value) = rec.pair()?;
                field_bytes = field_bytes.saturating_add(name.len() + value.len());
                if !response_field_ok(name, value)
                    || fields.len() >= RSP_FIELDS_MAX
                    || field_bytes > RSP_BYTES_MAX
                {
                    return Err(RecErr::Size);
                }
                fields.push((Box::from(name), value.to_vec()));
            }
            other => return Err(RecErr::Unknown(other)),
        }
    }
    if let Some(status) = challenge_status {
        Ok(SettleRead::Challenge(ChallengeRefusal {
            status,
            fields,
            body: challenge_body,
        }))
    } else {
        Ok(SettleRead::Fields(fields))
    }
}

/// Decodes declared `D_CHALLENGE_STATUS` describe items (`400..=499` or `503`, max 16 unique).
pub fn decode_challenge_statuses(describe: Records<'_>) -> Result<Vec<u16>, RecErr> {
    let mut statuses = Vec::new();
    for rec in describe {
        let rec = rec?;
        if rec.tag != t::D_CHALLENGE_STATUS {
            continue;
        }
        let s = rec.pod::<U32Rec>()?;
        if s._r != 0 {
            return Err(RecErr::Reserved);
        }
        if !challenge_status_ok(s.value) {
            return Err(RecErr::Size);
        }
        let code = u16::try_from(s.value).map_err(|_| RecErr::Size)?;
        if statuses.len() >= 16 || statuses.contains(&code) {
            return Err(RecErr::Size);
        }
        statuses.push(code);
    }
    Ok(statuses)
}

/// The identity of an OK verify answer as the bytes state it: the kept records (the contiguous ID_SUBJECT,
/// ID_GROUP*, ID_CLAIM* prefix of `id_len` bytes, then STRIP*, VF_AUDIENCE), the distilled facts, optional
/// validated response fields (`RSP_FIELD*`), optional opaque settlement context (`SETTLE_CTX?`), and the REPLAY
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
    /// Optional validated response headers (`RSP_FIELD*`) to attach to the client response.
    pub rsp_fields: Vec<(Box<str>, Vec<u8>)>,
    /// Optional opaque settlement context (`SETTLE_CTX`) handed back to `FB_SETTLE`.
    pub settle_ctx: Option<SecureVec>,
}

impl core::fmt::Debug for VerifiedIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifiedIdentity")
            .field("identity_bytes", &self.id_len)
            .field("has_replay", &self.replay.is_some())
            .field("rsp_fields", &self.rsp_fields.len())
            .field("has_settle_ctx", &self.settle_ctx.is_some())
            .finish_non_exhaustive()
    }
}

/// What one OK verify / verify_io answer said (§8.3): an identity (with or without a REPLAY claim the adapter
/// still has to win), `ISSUED_WANTED`, or a structured `ChallengeRefusal` (`CHALLENGE_STATUS` + headers/body).
#[derive(Debug)]
pub enum VerifyRead {
    Identity(VerifiedIdentity),
    IssuedWanted(Box<str>),
    Challenge(ChallengeRefusal),
}

/// Decodes an OK verify / verify_io answer (§8.3). Identity: ID_SUBJECT first and exactly once, then ID_GROUP*
/// and ID_CLAIM* (in any order between them, but contiguous: no ID_* after the first non-ID record), then STRIP*,
/// RSP_FIELD*, SETTLE_CTX?, FACT(F_CACHE_S)?, FACT(F_EXPIRES_AT_S)?, the verdict facts FACT_TEXT(VF_AUDIENCE)?,
/// FACT(VF_BOUND = 1)?, FACT(VF_LIVE_UNTIL)?, REPLAY? in any order. ISSUED_WANTED stands alone.
/// CHALLENGE_STATUS stands without ID_SUBJECT and may be followed by CHALLENGE_FIELD* and CHALLENGE_BODY?.
/// Generic METRIC records are skipped. Every other shape is RecErr (fail closed).
pub fn decode_verify_ok(mut records: Records<'_>) -> Result<VerifyRead, RecErr> {
    let mut w: Option<SecureVec> = None;
    let kept = |w: &Option<SecureVec>| w.as_ref().map_or(0, |w| w.len());
    let mut id_len: Option<usize> = None;
    let mut subject = false;
    let mut wanted: Option<&str> = None;
    let mut challenge_status: Option<u16> = None;
    let mut challenge_fields: Vec<(Box<str>, Vec<u8>)> = Vec::new();
    let mut challenge_field_bytes: usize = 0;
    let mut challenge_body: Option<Vec<u8>> = None;
    let mut rsp_fields: Vec<(Box<str>, Vec<u8>)> = Vec::new();
    let mut rsp_field_bytes: usize = 0;
    let mut settle_ctx: Option<SecureVec> = None;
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
        if challenge_status.is_some() {
            match rec.tag {
                t::CHALLENGE_FIELD => {
                    let (name, value) = rec.pair()?;
                    challenge_field_bytes =
                        challenge_field_bytes.saturating_add(name.len() + value.len());
                    if !response_field_ok(name, value)
                        || challenge_fields.len() >= abi::CHALLENGE_FIELDS_MAX
                        || challenge_field_bytes > abi::CHALLENGE_BYTES_MAX
                    {
                        return Err(RecErr::Size);
                    }
                    challenge_fields.push((Box::from(name), value.to_vec()));
                }
                t::CHALLENGE_BODY if challenge_body.is_none() => {
                    if rec.body.len() > abi::CHALLENGE_BODY_MAX {
                        return Err(RecErr::Size);
                    }
                    challenge_body = Some(rec.body.to_vec());
                }
                other => return Err(RecErr::Unknown(other)),
            }
            continue;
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
            t::CHALLENGE_STATUS if !any => {
                let s = rec.pod::<U32Rec>()?;
                if s._r != 0 {
                    return Err(RecErr::Reserved);
                }
                if !challenge_status_ok(s.value) {
                    return Err(RecErr::Size);
                }
                challenge_status = u16::try_from(s.value).ok();
            }
            other if !subject => return Err(RecErr::Unknown(other)),
            t::STRIP => {
                id_len.get_or_insert(kept(&w));
                rec.text()?;
                if let Some(w) = &mut w {
                    w.extend(frame).map_err(|_| RecErr::Size)?;
                }
            }
            t::RSP_FIELD => {
                id_len.get_or_insert(kept(&w));
                let (name, value) = rec.pair()?;
                rsp_field_bytes = rsp_field_bytes.saturating_add(name.len() + value.len());
                if !response_field_ok(name, value)
                    || rsp_fields.len() >= RSP_FIELDS_MAX
                    || rsp_field_bytes > RSP_BYTES_MAX
                {
                    return Err(RecErr::Size);
                }
                rsp_fields.push((Box::from(name), value.to_vec()));
            }
            t::SETTLE_CTX if settle_ctx.is_none() => {
                id_len.get_or_insert(kept(&w));
                if rec.body.is_empty() || rec.body.len() > abi::SETTLE_CTX_MAX {
                    return Err(RecErr::Size);
                }
                settle_ctx = Some(SecureVec::from(rec.body));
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
    if let Some(status) = challenge_status {
        return Ok(VerifyRead::Challenge(ChallengeRefusal {
            status,
            fields: challenge_fields,
            body: challenge_body,
        }));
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
        rsp_fields,
        settle_ctx,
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
        VerifyRead::Challenge(_) => Err(RecErr::Unknown(t::CHALLENGE_STATUS)),
    }
}

/// The most RSP_FIELD records one responder/verifier answer may carry, and the most name and value bytes they hold
/// together.
pub const RSP_FIELDS_MAX: usize = 16;
pub const RSP_BYTES_MAX: usize = 16 << 10;
/// The status range an RSP_STATUS may name.
pub const RSP_STATUS_RANGE: core::ops::RangeInclusive<u32> = 200..=599;

/// Response field names no plugin may write: framing, connection management, and host authority.
/// `proxy-*` names and pseudo-headers (`:status`, etc.) are refused beside these by `response_field_ok`.
const RSP_FORBIDDEN: [&str; 8] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "host",
];

/// Validates a plugin-supplied HTTP response header (`RSP_FIELD`, `CHALLENGE_FIELD`, `SETTLE_FIELD`, `RSP_HEADER`):
/// lowercase HTTP token name (`1..=128B`), not hop-by-hop/framing/host/`proxy-*`, value `<= 8192B` without CR/LF/NUL.
#[must_use]
pub fn response_field_ok(name: &str, value: &[u8]) -> bool {
    let token =
        |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.!#$%&'*+^`|~".contains(&b);
    (1..=128).contains(&name.len())
        && name.bytes().all(token)
        && !name.starts_with("proxy-")
        && !RSP_FORBIDDEN.contains(&name)
        && value.len() <= abi::CHALLENGE_MAX
        && !value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

fn respond_field_ok(name: &str, value: &[u8]) -> bool {
    response_field_ok(name, value)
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

/// Rejects any retired auth describe tag.
pub fn refuse_retired(describe: Records<'_>) -> Result<(), RecErr> {
    for rec in describe {
        let rec = rec?;
        if abi::RETIRED_TAGS.contains(&rec.tag) {
            return Err(RecErr::Unknown(rec.tag));
        }
    }
    Ok(())
}

/// Decodes an optional `D_CHALLENGE` `WWW-Authenticate` template validated with `challenge_ok`.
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

/// Decodes an optional `D_RESPONDER` method mask (mutually exclusive with `D_CARRIER`).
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

pub const MAX_CARRIERS: usize = 16;

/// Decodes up to `MAX_CARRIERS` unique `D_CARRIER` entries from describe records.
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

/// Decodes one `CarrierRec` plus nested `DC_FIELD` and optional `DC_SCHEME`.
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

/// Decodes an optional `D_BODY_MAX` limit (allowed only when `FB_NEEDS_BODY` is set).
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

/// Decodes an `outbound` OK answer (`CHAIN_SEED` is required iff `framed` is true).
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
