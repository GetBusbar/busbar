// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Typed auth adapter (`typed::auth::Auth`) over `kinds::auth` wire records.
//!
//! Fail-closed: `Verdict::allow` / `Login::allow` reject empty subjects, and `Answer` is lifetime-invariant
//! with no public constructor so only a completed sink can mint it.

use core::marker::PhantomData;

use super::auth::Auth;
use super::{Ctx, Fail};
use crate::auth::{self as wire, AuthReq, tag as atag};
use crate::host::Host;
use crate::need::ChainBytes;
use crate::plugin::Describe;
use crate::records::{FactRec, Full, Out, Records, Reply, U32Rec, Writer, tag};

/// Where an answer goes: the host's buffer (`Now`, a sync method) or the chain's reply (`Later`, an async one).
pub trait Sink: Writer + sealed::Sealed {}
mod sealed {
    pub trait Sealed {}
}
impl sealed::Sealed for Out<'_> {}
impl Sink for Out<'_> {}
impl sealed::Sealed for Reply {}
impl Sink for Reply {}
/// The sink of a sync method: the host's answer buffer, written in place.
pub type Now<'o> = Out<'o>;
/// The sink of an async method: the chain's answer, appended to the host's block when the chain ends.
pub type Later = Reply;

/// Proof that a verify or login answered through its sink. Only the sinks mint it.
#[must_use]
pub struct Answer<'w> {
    _w: PhantomData<fn(&'w ()) -> &'w ()>,
}
fn answered<'w>() -> Answer<'w> {
    Answer { _w: PhantomData }
}

/// The methods core may call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Methods(u64);
impl Methods {
    pub const NONE: Self = Self(0);
    pub const VERIFY: Self = Self(wire::M_VERIFY);
    pub const VERIFY_IO: Self = Self(wire::M_VERIFY_IO);
    pub const LOGIN: Self = Self(wire::M_LOGIN);
    pub const OUTBOUND: Self = Self(wire::M_OUTBOUND);
    pub const REFRESH: Self = Self(wire::M_REFRESH);
    pub const SERVE: Self = Self(wire::M_SERVE);
    pub const FRAME: Self = Self(wire::M_FRAME);
    pub const fn and(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// What core must know about this image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts(u64);
impl Facts {
    pub const NONE: Self = Self(0);
    /// `verify` reads the body itself (state the most it covers with `DescribeAuth::body_max`).
    pub const NEEDS_BODY: Self = Self(wire::FB_NEEDS_BODY);
    /// `outbound` signs the body's SHA-256 (`OutboundIn::body_sha256`).
    pub const NEEDS_BODY_HASH: Self = Self(wire::FB_NEEDS_BODY_HASH);
    pub const OPERATOR: Self = Self(wire::FB_OPERATOR);
    /// `outbound` may present the verified caller's own credential (`OutboundIn::caller_credentials`).
    pub const PASSTHROUGH: Self = Self(wire::FB_PASSTHROUGH);
    pub const LOGIN_REDIRECT: Self = Self(wire::FB_LOGIN_REDIRECT);
    pub const LOGIN_CREDENTIAL: Self = Self(wire::FB_LOGIN_CREDENTIAL);
    pub const PROVISION: Self = Self(wire::FB_PROVISION);
    /// Post-response settlement callback (`M_VERIFY_IO` required).
    pub const SETTLE: Self = Self(wire::FB_SETTLE);
    pub const fn and(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// What one outbound style consumes (`DescribeAuth::style_flags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style(u64);
impl Style {
    pub const SCOPE: Self = Self(wire::STYLE_SCOPE);
    pub const CALLER: Self = Self(wire::STYLE_CALLER);
    pub const PER_REQUEST: Self = Self(wire::STYLE_PER_REQUEST);
    pub const FRAME: Self = Self(wire::STYLE_FRAME);
    /// Auth revision 2: connect after the member's challenge (only with `CALLER`; §12.12 C1-C6).
    pub const CHALLENGE: Self = Self(wire::STYLE_CHALLENGE);
    /// Auth revision 2: intercept declared upstream challenge statuses (e.g. 402/401) and retry once via `outbound`.
    pub const OUTBOUND_CHALLENGE: Self = Self(wire::STYLE_OUTBOUND_CHALLENGE);
    pub const fn and(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Why a credential is not admitted: `Err(Deny::NotMine.into())`, or `Deny::BadCredential.because("..")`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deny {
    /// No credential this instance recognises (the next verifier may).
    NotMine,
    BadCredential,
    Expired,
    /// A state, nonce, proof or issuer check failed.
    SecurityCheck,
    /// The credential names a key this instance has not fetched: core refreshes once and asks again.
    KeysStale,
}
impl Deny {
    const fn code(self) -> u32 {
        match self {
            Deny::NotMine => wire::NOT_MINE,
            Deny::BadCredential => wire::BAD_CREDENTIAL,
            Deny::Expired => wire::EXPIRED,
            Deny::SecurityCheck => wire::SECURITY_CHECK,
            Deny::KeysStale => wire::KEYS_STALE,
        }
    }
    pub fn because(self, text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
        Fail::refused_because(self.code(), text)
    }
}
impl From<Deny> for Fail {
    fn from(d: Deny) -> Fail {
        Fail::refused(d.code())
    }
}

/// A verify's sink, used exactly once: admit a subject, ask for an issued credential, or answer as a responder.
pub struct Verdict<'w, W: Sink> {
    w: &'w mut W,
}
impl<'w, W: Sink> Verdict<'w, W> {
    /// Admit `subject` (non-empty, else BAD_CREDENTIAL); describe it on the `Identity`, then `done`.
    pub fn allow(self, subject: &str) -> Result<Identity<'w, W>, Fail> {
        allow(self.w, subject)
    }
    /// "Look up the core-issued credential with this id": core calls again with `Request::issued` set.
    pub fn lookup(self, issued_id: &str) -> Result<Answer<'w>, Fail> {
        self.w.put_text(atag::ISSUED_WANTED, issued_id)?;
        Ok(answered())
    }
    /// A responder image (`DescribeAuth::responder`) answers response fields and maybe a status, never a subject.
    pub fn respond(self) -> Responder<'w, W> {
        Responder { w: self.w }
    }
    /// Structured challenge refusal (`status` in `400..=499` or `503`), with validated headers and optional body.
    pub fn challenge(self, status: u16) -> Result<Challenge<'w, W>, Fail> {
        self.w.put_pod(
            atag::CHALLENGE_STATUS,
            &U32Rec {
                value: u32::from(status),
                _r: 0,
            },
        )?;
        Ok(Challenge { w: self.w })
    }
}

/// Structured HTTP challenge refusal sink (`CHALLENGE_FIELD*`, optional `CHALLENGE_BODY`).
pub struct Challenge<'w, W: Sink> {
    w: &'w mut W,
}
impl<'w, W: Sink> Challenge<'w, W> {
    pub fn field(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.w.put_pair(atag::CHALLENGE_FIELD, name, value)
    }
    pub fn body(&mut self, body: &[u8]) -> Result<(), Full> {
        self.w.put(atag::CHALLENGE_BODY, body)
    }
    pub fn done(self) -> Answer<'w> {
        answered()
    }
}

fn allow<'w, W: Sink>(w: &'w mut W, subject: &str) -> Result<Identity<'w, W>, Fail> {
    if subject.is_empty() {
        return Err(Deny::BadCredential.because("empty subject"));
    }
    w.put_text(tag::ID_SUBJECT, subject)?;
    Ok(Identity { w })
}

/// The admitted subject's identity, written in order: groups, claims, then strips, facts and a replay claim.
pub struct Identity<'w, W: Sink> {
    w: &'w mut W,
}
impl<'w, W: Sink> Identity<'w, W> {
    pub fn group(&mut self, group: &str) -> Result<(), Full> {
        self.w.put_text(tag::ID_GROUP, group)
    }
    pub fn claim(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.w.put_pair(tag::ID_CLAIM, name, value)
    }
    /// A request header core removes before the upstream sees it.
    pub fn strip(&mut self, header: &str) -> Result<(), Full> {
        self.w.put_text(atag::STRIP, header)
    }
    /// How long core may cache this verdict, in seconds (0: never).
    pub fn cache_s(&mut self, seconds: u64) -> Result<(), Full> {
        self.w.put_fact(wire::F_CACHE_S, seconds)
    }
    pub fn expires_at_s(&mut self, epoch_s: u64) -> Result<(), Full> {
        self.w.put_fact(wire::F_EXPIRES_AT_S, epoch_s)
    }
    pub fn live_until_s(&mut self, epoch_s: u64) -> Result<(), Full> {
        self.w.put_fact(wire::VF_LIVE_UNTIL, epoch_s)
    }
    /// The audience the credential is bound to; core compares it with the route's.
    pub fn audience(&mut self, audience: &str) -> Result<(), Full> {
        self.w.put_fact_text(wire::VF_AUDIENCE, audience)
    }
    /// The credential is sender-constrained and its proof verified.
    pub fn bound(&mut self) -> Result<(), Full> {
        self.w.put_fact(wire::VF_BOUND, 1)
    }
    /// Core claims `key` once for `ttl_s` before admitting; a replayed claim is refused.
    pub fn replay(&mut self, key: &str, ttl_s: u64) -> Result<(), Full> {
        self.w
            .put_pod_tail(atag::REPLAY, &wire::ReplayRec { ttl_s }, key.as_bytes())
    }
    /// Attach a validated response header (`RSP_FIELD`) onto the client response when verified.
    pub fn response_field(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.w.put_pair(atag::RSP_FIELD, name, value)
    }
    /// Attach opaque settlement context (`SETTLE_CTX`) handed back to `Auth::settle`.
    pub fn settle_context(&mut self, ctx: &[u8]) -> Result<(), Full> {
        self.w.put(atag::SETTLE_CTX, ctx)
    }
    /// One observation of declared metric `id`, added to its counter.
    pub fn count(&mut self, id: u32, n: u64) -> Result<(), Full> {
        count(&mut *self.w, id, n)
    }
    pub fn done(self) -> Answer<'w> {
        answered()
    }
}

fn count<W: Writer>(w: &mut W, id: u32, n: u64) -> Result<(), Full> {
    w.put_metric(id, crate::records::metric::MX_ADD, n as f64, &[])
}

/// A responder's answer: response fields core writes onto this request's answer, and maybe its status.
pub struct Responder<'w, W: Sink> {
    w: &'w mut W,
}
impl<'w, W: Sink> Responder<'w, W> {
    pub fn field(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.w.put_pair(atag::RSP_FIELD, name, value)
    }
    /// Core answers this status (200..=299) with an empty body and calls no verifier.
    pub fn status(self, status: u16) -> Result<Answer<'w>, Fail> {
        let value = u32::from(status);
        self.w.put_pod(atag::RSP_STATUS, &U32Rec { value, _r: 0 })?;
        Ok(answered())
    }
    pub fn done(self) -> Answer<'w> {
        answered()
    }
}

/// A login's sink, used exactly once.
pub struct Login<'w, W: Sink> {
    w: &'w mut W,
}
impl<'w, W: Sink> Login<'w, W> {
    /// BEGIN: send the browser to `url`; core keeps `state` and hands it back at COMPLETE.
    pub fn redirect(self, url: &str, state: &[u8]) -> Result<Answer<'w>, Fail> {
        self.w.put_text(atag::REDIRECT, url)?;
        self.w.put(atag::STATE, state)?;
        Ok(answered())
    }
    /// The user logged in as `subject` (non-empty, else BAD_CREDENTIAL).
    pub fn allow(self, subject: &str) -> Result<Identity<'w, W>, Fail> {
        allow(self.w, subject)
    }
    /// A caller connection (`LoginIn::connect`) completed: the grant core keeps for that upstream.
    pub fn grant(self, grant: &[u8]) -> Result<Answer<'w>, Fail> {
        self.w.put(atag::GRANT, grant)?;
        Ok(answered())
    }
}

/// An outbound answer: the credential's request headers and query parameters, and how long it stays valid.
pub struct Outbound<'w> {
    w: &'w mut Reply,
}
impl Outbound<'_> {
    /// Size the answer once, before the first write, so a credential is never left in a grown-out copy.
    pub fn reserve(&mut self, bytes: usize) {
        if self.w.is_empty() {
            *self.w = Reply::with_capacity(bytes);
        }
    }
    pub fn header(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.w.put_pair(atag::SET_HEADER, name, value)
    }
    pub fn query(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.w.put_pair(atag::SET_QUERY, name, value)
    }
    /// The credential's whole remaining validity as its issuer stated it, in seconds.
    pub fn cache_s(&mut self, seconds: u64) -> Result<(), Full> {
        self.w.put_fact(wire::F_CACHE_S, seconds)
    }
    /// The refreshed caller grant, stored in place of `OutboundIn::caller_grant`.
    pub fn grant_update(&mut self, grant: &[u8]) -> Result<(), Full> {
        self.w.put(atag::GRANT_UPDATE, grant)
    }
    /// A framing style's first chain state (1..=1024 bytes).
    pub fn chain_seed(&mut self, seed: &[u8]) -> Result<(), Full> {
        self.w.put(atag::CHAIN_SEED, seed)
    }
}

/// A frame answer: the wrapped message (written from parts) and the next chain state, each once.
pub struct Framed<'w> {
    w: &'w mut Reply,
}
impl Framed<'_> {
    pub fn out(&mut self, parts: &[&[u8]]) -> Result<(), Full> {
        self.w.put_parts(atag::FR_OUT, parts)
    }
    pub fn chain_next(&mut self, state: &[u8]) -> Result<(), Full> {
        self.w.put(atag::FR_CHAIN_NEXT, state)
    }
}

/// A provisioning answer: status (200..=599), headers, body.
pub struct Served<'w> {
    w: &'w mut Reply,
}
impl Served<'_> {
    pub fn status(&mut self, status: u16) -> Result<(), Full> {
        let value = u32::from(status);
        self.w.put_pod(atag::SV_STATUS, &U32Rec { value, _r: 0 })
    }
    pub fn header(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.w.put_pair(atag::SV_HEADER, name, value)
    }
    pub fn body(&mut self, body: &[u8]) -> Result<(), Full> {
        self.w.put(atag::SV_BODY, body)
    }
}

/// A post-response settlement answer (`Facts::SETTLE`): validated response headers or a fail-closed challenge.
pub struct Settled<'w> {
    w: &'w mut Reply,
}
impl<'w> Settled<'w> {
    pub fn field(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.w.put_pair(atag::SETTLE_FIELD, name, value)
    }
    pub fn challenge(self, status: u16) -> Result<Challenge<'w, Later>, Fail> {
        self.w.put_pod(
            atag::CHALLENGE_STATUS,
            &U32Rec {
                value: u32::from(status),
                _r: 0,
            },
        )?;
        Ok(Challenge { w: self.w })
    }
}

/// A refresh answer: when to refresh next, and metric observations.
pub struct Refreshed<'w> {
    w: &'w mut Reply,
}
impl Refreshed<'_> {
    pub fn next_refresh_s(&mut self, seconds: u64) -> Result<(), Full> {
        self.w.put_fact(wire::F_NEXT_REFRESH_S, seconds)
    }
    pub fn count(&mut self, id: u32, n: u64) -> Result<(), Full> {
        count(&mut *self.w, id, n)
    }
}

/// A login's step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Start a browser redirect login.
    Begin,
    /// The browser came back (`LoginIn::callback_query`, `LoginIn::state`).
    Complete,
    /// A username and password form.
    Credential,
    /// A step this vocabulary does not name: the plugin refuses it in its own words.
    Other(u32),
}

/// One presented request header (lowercase name).
#[derive(Clone, Copy, Debug)]
pub struct Header<'a> {
    pub name: &'a str,
    pub value: &'a [u8],
}

#[derive(Clone, Copy)]
enum Headers<'a> {
    View(&'a [crate::types::Pair<'a>]),
    Records(&'a [u8]),
}

/// One inbound request head, borrowed in place.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    /// The authority as the client sent it (`:authority`, else `Host`); never in `headers` on h2.
    pub authority: &'a str,
    pub peer: &'a str,
    pub tls_peer_cert: &'a [u8],
    /// Empty unless the image states `Facts::NEEDS_BODY`.
    pub body: &'a [u8],
    /// The core-issued credential after a `Verdict::lookup` (empty when the id is unknown).
    pub issued: &'a [u8],
    /// This is the second call, after a `Verdict::lookup`.
    pub looked_up: bool,
    pub now_s: u64,
    headers: Headers<'a>,
}
impl<'a> Request<'a> {
    pub fn headers(&self) -> impl Iterator<Item = Header<'a>> + use<'a> {
        let (view, recs) = match self.headers {
            Headers::View(view) => (view, &b""[..]),
            Headers::Records(bytes) => (&[][..], bytes),
        };
        let view = view.iter().map(|p| Header {
            name: p.name.get(),
            value: p.value.get(),
        });
        view.chain(pairs(recs, tag::PAIR).map(|(name, value)| Header { name, value }))
    }
    fn of(r: &AuthReq<'a>) -> Self {
        Request {
            method: r.method.get(),
            path: r.path.get(),
            query: r.query.get(),
            authority: r.authority.get(),
            peer: r.peer.get(),
            tls_peer_cert: r.tls_peer_cert.get(),
            body: r.body.get(),
            issued: r.issued.get(),
            looked_up: r.flags & wire::REQ_ISSUED_LOOKED_UP != 0,
            now_s: r.now_s,
            headers: Headers::View(r.headers.get()),
        }
    }
}

/// The records of one async request, read in place. A record core sent twice: the last one counts.
fn find(bytes: &[u8], want: u16) -> Option<&[u8]> {
    Records::new(bytes)
        .map_while(Result::ok)
        .filter(|rec| rec.tag == want)
        .last()
        .map(|rec| rec.body)
}
fn text(bytes: &[u8], want: u16) -> Option<&str> {
    find(bytes, want).and_then(|b| core::str::from_utf8(b).ok())
}
fn pairs(bytes: &[u8], want: u16) -> impl Iterator<Item = (&str, &[u8])> {
    Records::new(bytes)
        .map_while(Result::ok)
        .filter(move |rec| rec.tag == want)
        .filter_map(|rec| rec.pair().ok())
}
fn fact(bytes: &[u8], key: u32) -> Option<u64> {
    Records::new(bytes)
        .map_while(Result::ok)
        .filter(|rec| rec.tag == tag::FACT)
        .filter_map(|rec| rec.pod::<FactRec>().ok())
        .filter(|f| f.key == key)
        .last()
        .map(|f| f.value)
}

/// One async method's request, read in place with `read` (any time during the call, before or after host I/O).
pub struct Input<V> {
    bytes: ChainBytes,
    _v: PhantomData<fn() -> V>,
}

macro_rules! views {
    ($($View:ident),*) => {$(
        impl Input<$View<'_>> {
            pub fn read<R>(&self, f: impl FnOnce($View<'_>) -> R) -> R {
                self.bytes.with(|bytes| f($View::at(bytes)))
            }
        }
    )*};
}
views!(Request, LoginIn, OutboundIn, FrameIn, ServeIn, SettleIn);

/// Post-response settlement request inputs (`Facts::SETTLE`).
#[derive(Clone, Copy)]
pub struct SettleIn<'a>(&'a [u8]);
impl<'a> SettleIn<'a> {
    fn at(b: &'a [u8]) -> Self {
        SettleIn(b)
    }
    pub fn status(&self) -> u16 {
        Records::new(self.0)
            .map_while(Result::ok)
            .find(|rec| rec.tag == atag::S_STATUS)
            .and_then(|rec| rec.pod::<U32Rec>().ok())
            .and_then(|s| u16::try_from(s.value).ok())
            .unwrap_or(0)
    }
    pub fn subject(&self) -> &'a str {
        text(self.0, tag::ID_SUBJECT).unwrap_or_default()
    }
    pub fn context(&self) -> &'a [u8] {
        find(self.0, atag::S_CONTEXT).unwrap_or_default()
    }
    pub fn headers(&self) -> impl Iterator<Item = Header<'a>> + use<'a> {
        pairs(self.0, atag::S_FIELD).map(|(name, value)| Header { name, value })
    }
    pub fn now_s(&self) -> Option<u64> {
        fact(self.0, wire::F_NOW_S)
    }
}

impl<'a> Request<'a> {
    /// verify_io's request records: AuthReq's fields in order.
    fn at(b: &'a [u8]) -> Self {
        Request {
            method: text(b, atag::Q_METHOD).unwrap_or_default(),
            path: text(b, atag::Q_PATH).unwrap_or_default(),
            query: text(b, atag::Q_QUERY).unwrap_or_default(),
            authority: text(b, atag::Q_AUTHORITY).unwrap_or_default(),
            peer: text(b, atag::Q_PEER).unwrap_or_default(),
            tls_peer_cert: find(b, atag::Q_TLS_CERT).unwrap_or_default(),
            body: find(b, atag::Q_BODY).unwrap_or_default(),
            issued: find(b, atag::Q_ISSUED).unwrap_or_default(),
            looked_up: find(b, atag::Q_ISSUED).is_some(),
            now_s: fact(b, wire::F_NOW_S).unwrap_or_default(),
            headers: Headers::Records(b),
        }
    }
}

/// A login's inputs (each `None` when core did not send it).
#[derive(Clone, Copy)]
pub struct LoginIn<'a>(&'a [u8]);
impl<'a> LoginIn<'a> {
    fn at(b: &'a [u8]) -> Self {
        LoginIn(b)
    }
    pub fn return_to(&self) -> Option<&'a str> {
        text(self.0, atag::L_RETURN_TO)
    }
    pub fn redirect_uri(&self) -> Option<&'a str> {
        text(self.0, atag::L_REDIRECT_URI)
    }
    pub fn state_key(&self) -> Option<&'a str> {
        text(self.0, atag::L_STATE_KEY)
    }
    pub fn nonce(&self) -> Option<&'a str> {
        text(self.0, atag::L_NONCE)
    }
    pub fn callback_query(&self) -> Option<&'a str> {
        text(self.0, atag::L_CALLBACK_QUERY)
    }
    /// The `state` a BEGIN answered, as core kept it.
    pub fn state(&self) -> Option<&'a [u8]> {
        find(self.0, atag::L_STATE)
    }
    pub fn username(&self) -> Option<&'a str> {
        text(self.0, atag::L_USERNAME)
    }
    pub fn password(&self) -> Option<&'a [u8]> {
        find(self.0, atag::L_PASSWORD)
    }
    /// A caller-connection login: the configured upstream's name.
    pub fn connect(&self) -> Option<&'a str> {
        text(self.0, atag::L_CONNECT)
    }
    pub fn scope(&self) -> Option<&'a str> {
        text(self.0, atag::L_SCOPE)
    }
    /// Auth revision 2 (a STYLE_CHALLENGE style's connect BEGIN): the member's `Bearer` challenge the caller's
    /// connect URL was minted with.
    pub fn challenge(&self) -> Option<&'a str> {
        text(self.0, atag::L_CHALLENGE)
    }
    /// Auth revision 2 (a STYLE_CHALLENGE style's connect BEGIN): the caller's stored grant (the O_CALLER_GRANT
    /// bytes), when core holds one.
    pub fn prior_grant(&self) -> Option<&'a [u8]> {
        find(self.0, atag::L_PRIOR_GRANT)
    }
    /// Upstream HTTP status code alongside `challenge` (`L_CHALLENGE_STATUS`).
    pub fn challenge_status(&self) -> Option<u16> {
        Records::new(self.0)
            .map_while(Result::ok)
            .find(|rec| rec.tag == atag::L_CHALLENGE_STATUS)
            .and_then(|rec| rec.pod::<U32Rec>().ok())
            .and_then(|s| u16::try_from(s.value).ok())
    }
}

/// An outbound request: the upstream request the credential is for, and what core lends.
#[derive(Clone, Copy)]
pub struct OutboundIn<'a>(&'a [u8]);
impl<'a> OutboundIn<'a> {
    fn at(b: &'a [u8]) -> Self {
        OutboundIn(b)
    }
    pub fn method(&self) -> &'a str {
        text(self.0, atag::O_METHOD).unwrap_or_default()
    }
    pub fn url(&self) -> &'a str {
        text(self.0, atag::O_URL).unwrap_or_default()
    }
    pub fn headers(&self) -> impl Iterator<Item = Header<'a>> + use<'a> {
        pairs(self.0, tag::PAIR).map(|(name, value)| Header { name, value })
    }
    pub fn body_sha256(&self) -> Option<&'a [u8]> {
        find(self.0, atag::O_BODY_SHA256)
    }
    /// The verified caller's own credential lines core lends (`Facts::PASSTHROUGH` only).
    pub fn caller_credentials(&self) -> impl Iterator<Item = Header<'a>> + use<'a> {
        pairs(self.0, atag::O_CALLER_CRED).map(|(name, value)| Header { name, value })
    }
    pub fn scope(&self) -> Option<&'a str> {
        text(self.0, atag::O_SCOPE)
    }
    pub fn caller_grant(&self) -> Option<&'a [u8]> {
        find(self.0, atag::O_CALLER_GRANT)
    }
    /// The least remaining validity core accepts for a held credential, in seconds.
    pub fn min_valid_s(&self) -> Option<u64> {
        fact(self.0, wire::F_MIN_VALID_S)
    }
    pub fn now_s(&self) -> Option<u64> {
        fact(self.0, wire::F_NOW_S)
    }
    /// Upstream HTTP status code on an outbound challenge retry (`O_CHALLENGE_STATUS`).
    pub fn challenge_status(&self) -> Option<u16> {
        Records::new(self.0)
            .map_while(Result::ok)
            .find(|rec| rec.tag == atag::O_CHALLENGE_STATUS)
            .and_then(|rec| rec.pod::<U32Rec>().ok())
            .and_then(|s| u16::try_from(s.value).ok())
    }
    /// Upstream challenge headers on an outbound challenge retry (`O_CHALLENGE*`).
    pub fn challenge_headers(&self) -> impl Iterator<Item = Header<'a>> + use<'a> {
        pairs(self.0, atag::O_CHALLENGE).map(|(name, value)| Header { name, value })
    }
}

/// One message of a held stream to wrap.
#[derive(Clone, Copy)]
pub struct FrameIn<'a>(&'a [u8]);
impl<'a> FrameIn<'a> {
    fn at(b: &'a [u8]) -> Self {
        FrameIn(b)
    }
    /// The stream's orderly end: the payload is empty and the answer is the style's terminator.
    pub fn last(&self) -> bool {
        Records::new(self.0)
            .map_while(Result::ok)
            .find(|rec| rec.tag == atag::FR_HEAD)
            .and_then(|rec| rec.pod::<wire::FrameRec>().ok())
            .is_some_and(|h| h.flags & wire::FRAME_LAST != 0)
    }
    pub fn chain(&self) -> &'a [u8] {
        find(self.0, atag::FR_CHAIN).unwrap_or_default()
    }
    pub fn payload(&self) -> &'a [u8] {
        find(self.0, atag::FR_PAYLOAD).unwrap_or_default()
    }
    pub fn now_s(&self) -> Option<u64> {
        fact(self.0, wire::F_NOW_S)
    }
    /// Upstream HTTP status code on an outbound challenge retry (`O_CHALLENGE_STATUS`).
    pub fn challenge_status(&self) -> Option<u16> {
        Records::new(self.0)
            .map_while(Result::ok)
            .find(|rec| rec.tag == atag::O_CHALLENGE_STATUS)
            .and_then(|rec| rec.pod::<U32Rec>().ok())
            .and_then(|s| u16::try_from(s.value).ok())
    }
    /// Upstream challenge headers on an outbound challenge retry (`O_CHALLENGE*`).
    pub fn challenge_headers(&self) -> impl Iterator<Item = Header<'a>> + use<'a> {
        pairs(self.0, atag::O_CHALLENGE).map(|(name, value)| Header { name, value })
    }
}

/// One provisioning request core routed to this instance.
#[derive(Clone, Copy)]
pub struct ServeIn<'a>(&'a [u8]);
impl<'a> ServeIn<'a> {
    fn at(b: &'a [u8]) -> Self {
        ServeIn(b)
    }
    pub fn method(&self) -> &'a str {
        text(self.0, atag::Q_METHOD).unwrap_or_default()
    }
    pub fn path(&self) -> &'a str {
        text(self.0, atag::Q_PATH).unwrap_or_default()
    }
    pub fn query(&self) -> &'a str {
        text(self.0, atag::Q_QUERY).unwrap_or_default()
    }
    pub fn headers(&self) -> impl Iterator<Item = Header<'a>> + use<'a> {
        pairs(self.0, tag::PAIR).map(|(name, value)| Header { name, value })
    }
    pub fn body(&self) -> &'a [u8] {
        find(self.0, atag::Q_BODY).unwrap_or_default()
    }
    pub fn client(&self) -> &'a str {
        text(self.0, atag::Q_CLIENT).unwrap_or_default()
    }
}

/// The auth describe items, written in the order the plugin calls them from `Plugin::describe`.
pub trait DescribeAuth {
    /// A request header carrying a credential (`scheme`: the word its value starts with; `proof`: a proof line).
    fn carrier(&mut self, header: &str, scheme: Option<&str>, proof: bool) -> &mut Self;
    /// A responder image, answering a status only for these route methods (GET 1, HEAD 2, ... OPTIONS 64).
    fn responder(&mut self, route_methods: u64) -> &mut Self;
    /// The most body bytes the credential covers (`Facts::NEEDS_BODY`).
    fn body_max(&mut self, bytes: u64) -> &mut Self;
    /// The core-issued credential kind this image looks up, and its shape: id length, secret length, and the id
    /// prefix, id alphabet and secret alphabet.
    fn issued(&mut self, kind: &str, id_len: u32, secret_len: u32, texts: [&str; 3]) -> &mut Self;
    fn outbound_style(&mut self, word: &str) -> &mut Self;
    fn style_flags(&mut self, word: &str, flags: Style) -> &mut Self;
    fn style_schema(&mut self, word: &str, json_schema: &str) -> &mut Self;
    /// Declare an upstream HTTP challenge status (`400..=499` or `503`) handled by this outbound plugin.
    fn challenge_status(&mut self, status: u16) -> &mut Self;
}

impl DescribeAuth for Describe<'_> {
    fn carrier(&mut self, header: &str, scheme: Option<&str>, proof: bool) -> &mut Self {
        let flags = if proof { wire::CF_PROOF } else { 0 };
        let head = wire::CarrierRec {
            place: wire::CF_HEADER,
            flags,
        };
        self.item_pod_nested(atag::D_CARRIER, &head, |n| {
            n.put_text(atag::DC_FIELD, header)?;
            scheme.map_or(Ok(()), |s| n.put_text(atag::DC_SCHEME, s))
        })
    }
    fn responder(&mut self, route_methods: u64) -> &mut Self {
        self.item(atag::D_RESPONDER, &route_methods.to_le_bytes())
    }
    fn body_max(&mut self, bytes: u64) -> &mut Self {
        self.item(atag::D_BODY_MAX, &bytes.to_ne_bytes())
    }
    fn issued(&mut self, kind: &str, id_len: u32, secret_len: u32, texts: [&str; 3]) -> &mut Self {
        let shape = wire::IssuedShapeRec { id_len, secret_len };
        self.item_text(atag::D_ISSUED_KIND, kind).item_pod_nested(
            atag::D_ISSUED_SHAPE,
            &shape,
            |n| texts.into_iter().try_for_each(|t| n.put_text(tag::TEXT, t)),
        )
    }
    fn outbound_style(&mut self, word: &str) -> &mut Self {
        self.item_text(atag::D_OUTBOUND_STYLE, word)
    }
    fn style_flags(&mut self, word: &str, flags: Style) -> &mut Self {
        self.item_parts(
            atag::D_STYLE_FLAGS,
            &[&flags.0.to_le_bytes(), word.as_bytes()],
        )
    }
    fn style_schema(&mut self, word: &str, json_schema: &str) -> &mut Self {
        self.item_nested(atag::D_STYLE_SCHEMA, |n| {
            n.put_text(tag::TEXT, word)?;
            n.put_text(tag::TEXT, json_schema)
        })
    }
    fn challenge_status(&mut self, status: u16) -> &mut Self {
        self.item_parts(
            atag::D_CHALLENGE_STATUS,
            &[&u32::from(status).to_le_bytes(), &0u32.to_le_bytes()],
        )
    }
}

/// `Open::describe`, in the auth images' order: D_METHODS and D_FACTS from the trait's consts, the schema, then the
/// plugin's own items (generic and `DescribeAuth`) as it calls them. No methods leaves the kind default, which the
/// shim appends last; an empty schema (a skeleton image) is not stated.
pub fn describe<T: Auth>(d: &mut Describe<'_>) {
    if T::METHODS != Methods::NONE {
        d.methods(T::METHODS.0);
    }
    if T::FACTS != Facts::NONE {
        d.facts(T::FACTS.0);
    }
    if !T::SCHEMA.is_empty() {
        d.schema(T::SCHEMA);
    }
    T::describe(d);
}

/// `Open::settled`: the generic part, then the discovered authorization endpoint, last.
pub fn settled<T: Auth>(p: &T, w: &mut Out<'_>) -> Result<(), Full> {
    super::adapter::settled(p, w)?;
    p.authorization_endpoint()
        .map_or(Ok(()), |url| w.put_text(atag::AUTHORIZATION_ENDPOINT, url))
}

/// The legacy sync `Auth::verify`: the view re-wrapped (pointer copies), the answer written in place.
pub fn verify<T: Auth>(p: &T, h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
    let _: Answer<'_> = p.verify(Ctx::new(h), &Request::of(req), Verdict { w: out })?;
    Ok(())
}

/// The legacy async `Auth::verify_io` (also dispatches `Facts::SETTLE` calls carrying `S_STATUS`).
pub async fn verify_io<T: Auth>(p: &T, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
    let mut out = Reply::new();
    let is_settle = req.with(|bytes| find(bytes, atag::S_STATUS).is_some());
    if is_settle {
        let input = Input {
            bytes: req,
            _v: PhantomData,
        };
        p.settle(Ctx::new(h), input, Settled { w: &mut out })
            .await?;
        return Ok(out);
    }
    let input = Input {
        bytes: req,
        _v: PhantomData,
    };
    let _: Answer<'_> = p
        .verify_io(Ctx::new(h), input, Verdict { w: &mut out })
        .await?;
    Ok(out)
}

/// The legacy async `Auth::login`. A step core does not define reaches the plugin as `Step::Other`.
pub async fn login<T: Auth>(
    p: &T,
    h: &'static Host,
    step: u32,
    input: ChainBytes,
) -> Result<Reply, Fail> {
    let step = match step {
        wire::LOGIN_BEGIN => Step::Begin,
        wire::LOGIN_COMPLETE => Step::Complete,
        wire::LOGIN_CREDENTIAL => Step::Credential,
        other => Step::Other(other),
    };
    let mut out = Reply::new();
    let input = Input {
        bytes: input,
        _v: PhantomData,
    };
    let _: Answer<'_> = p
        .login(Ctx::new(h), step, input, Login { w: &mut out })
        .await?;
    Ok(out)
}

/// The legacy async `Auth::outbound`.
pub async fn outbound<T: Auth>(p: &T, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
    let mut out = Reply::new();
    let input = Input {
        bytes: req,
        _v: PhantomData,
    };
    p.outbound(Ctx::new(h), input, &mut Outbound { w: &mut out })
        .await?;
    Ok(out)
}

/// The legacy async `Auth::frame`.
pub async fn frame<T: Auth>(p: &T, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
    let mut out = Reply::new();
    let input = Input {
        bytes: req,
        _v: PhantomData,
    };
    p.frame(Ctx::new(h), input, &mut Framed { w: &mut out })
        .await?;
    Ok(out)
}

/// The legacy async `Auth::serve`.
pub async fn serve<T: Auth>(p: &T, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
    let mut out = Reply::new();
    let input = Input {
        bytes: req,
        _v: PhantomData,
    };
    p.serve(Ctx::new(h), input, &mut Served { w: &mut out })
        .await?;
    Ok(out)
}

/// The legacy async `Auth::refresh`.
pub async fn refresh<T: Auth>(p: &T, h: &'static Host) -> Result<Reply, Fail> {
    let mut out = Reply::new();
    p.refresh(Ctx::new(h), &mut Refreshed { w: &mut out })
        .await?;
    Ok(out)
}

/// `typed_plugin!(Auth, T, ..)`'s kind arm: the legacy auth trait over the typed one.
#[doc(hidden)]
#[macro_export]
macro_rules! __typed_auth {
    ($T:ty) => {
        impl $crate::Auth for $T {
            fn verify(
                &self,
                h: &$crate::__wire::host::Host,
                req: &$crate::auth::AuthReq<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::auth_adapter::verify(self, h, req, out)
            }
            fn verify_io(
                &self,
                h: &'static $crate::__wire::host::Host,
                req: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::auth_adapter::verify_io(self, h, req)
            }
            fn login(
                &self,
                h: &'static $crate::__wire::host::Host,
                step: u32,
                input: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::auth_adapter::login(self, h, step, input)
            }
            fn outbound(
                &self,
                h: &'static $crate::__wire::host::Host,
                req: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::auth_adapter::outbound(self, h, req)
            }
            fn refresh(
                &self,
                h: &'static $crate::__wire::host::Host,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::auth_adapter::refresh(self, h)
            }
            fn serve(
                &self,
                h: &'static $crate::__wire::host::Host,
                req: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::auth_adapter::serve(self, h, req)
            }
            fn frame(
                &self,
                h: &'static $crate::__wire::host::Host,
                req: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::auth_adapter::frame(self, h, req)
            }
        }
    };
}

/// Every record of a request in order, for a plugin that judges the request's shape itself (duplicates, records
/// it does not know): `Some(Ok((tag, body)))`, then `Some(Err(()))` once at a framing fault, which ends the walk.
fn walk(bytes: &[u8]) -> impl Iterator<Item = Result<(u16, &[u8]), ()>> {
    let mut recs = Records::new(bytes);
    let mut done = false;
    core::iter::from_fn(move || {
        if done {
            return None;
        }
        match recs.next()? {
            Ok(rec) => Some(Ok((rec.tag, rec.body))),
            Err(_) => {
                done = true;
                Some(Err(()))
            }
        }
    })
}

/// One record of a login request, as `LoginIn::records` walks them (the body as sent, not judged).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginRecord<'a> {
    ReturnTo(&'a [u8]),
    RedirectUri(&'a [u8]),
    StateKey(&'a [u8]),
    Nonce(&'a [u8]),
    CallbackQuery(&'a [u8]),
    State(&'a [u8]),
    Username(&'a [u8]),
    Password(&'a [u8]),
    Connect(&'a [u8]),
    Scope(&'a [u8]),
    /// Auth revision 2: L_CHALLENGE.
    Challenge(&'a [u8]),
    /// Auth revision 2: L_PRIOR_GRANT.
    PriorGrant(&'a [u8]),
    /// Auth revision 2: L_CHALLENGE_STATUS (`U32Rec`).
    ChallengeStatus(&'a [u8]),
    /// A record this vocabulary does not name for a login.
    Other,
    /// The request's framing is broken here; the walk ends.
    Malformed,
}

impl<'a> LoginIn<'a> {
    /// Every record in order, duplicates included.
    pub fn records(&self) -> impl Iterator<Item = LoginRecord<'a>> + use<'a> {
        walk(self.0).map(|rec| {
            let Ok((t, b)) = rec else {
                return LoginRecord::Malformed;
            };
            match t {
                atag::L_RETURN_TO => LoginRecord::ReturnTo(b),
                atag::L_REDIRECT_URI => LoginRecord::RedirectUri(b),
                atag::L_STATE_KEY => LoginRecord::StateKey(b),
                atag::L_NONCE => LoginRecord::Nonce(b),
                atag::L_CALLBACK_QUERY => LoginRecord::CallbackQuery(b),
                atag::L_STATE => LoginRecord::State(b),
                atag::L_USERNAME => LoginRecord::Username(b),
                atag::L_PASSWORD => LoginRecord::Password(b),
                atag::L_CONNECT => LoginRecord::Connect(b),
                atag::L_SCOPE => LoginRecord::Scope(b),
                atag::L_CHALLENGE => LoginRecord::Challenge(b),
                atag::L_PRIOR_GRANT => LoginRecord::PriorGrant(b),
                atag::L_CHALLENGE_STATUS => LoginRecord::ChallengeStatus(b),
                _ => LoginRecord::Other,
            }
        })
    }
}

/// One record of an outbound request, as `OutboundIn::records` walks them (the body as sent, not judged). The
/// typed accessors answer what they can read (a non-UTF-8 `scope` is `None`, and they stop at a framing fault);
/// a plugin that must refuse a malformed request walks this instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundRecord<'a> {
    Method(&'a [u8]),
    Url(&'a [u8]),
    /// A PAIR: one header of the upstream request (pair shape).
    Header(&'a [u8]),
    BodySha256(&'a [u8]),
    /// O_CALLER_CRED (pair shape).
    CallerCred(&'a [u8]),
    Scope(&'a [u8]),
    CallerGrant(&'a [u8]),
    /// O_CHALLENGE (pair shape).
    Challenge(&'a [u8]),
    /// O_CHALLENGE_STATUS (`U32Rec`).
    ChallengeStatus(&'a [u8]),
    /// A FACT (Pod `FactRec`).
    Fact(&'a [u8]),
    /// A record this vocabulary does not name for an outbound request.
    Other,
    /// The request's framing is broken here; the walk ends.
    Malformed,
}

impl<'a> OutboundIn<'a> {
    /// Every record in order, duplicates included.
    pub fn records(&self) -> impl Iterator<Item = OutboundRecord<'a>> + use<'a> {
        walk(self.0).map(|rec| {
            let Ok((t, b)) = rec else {
                return OutboundRecord::Malformed;
            };
            match t {
                atag::O_METHOD => OutboundRecord::Method(b),
                atag::O_URL => OutboundRecord::Url(b),
                tag::PAIR => OutboundRecord::Header(b),
                atag::O_BODY_SHA256 => OutboundRecord::BodySha256(b),
                atag::O_CALLER_CRED => OutboundRecord::CallerCred(b),
                atag::O_SCOPE => OutboundRecord::Scope(b),
                atag::O_CALLER_GRANT => OutboundRecord::CallerGrant(b),
                atag::O_CHALLENGE => OutboundRecord::Challenge(b),
                atag::O_CHALLENGE_STATUS => OutboundRecord::ChallengeStatus(b),
                tag::FACT => OutboundRecord::Fact(b),
                _ => OutboundRecord::Other,
            }
        })
    }
}

/// One record of a frame request, as `FrameIn::records` walks them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRecord<'a> {
    /// The frame head: `last` = the stream's orderly end; `known` = no flag bit core does not define and no
    /// reserved bits set.
    Head {
        last: bool,
        known: bool,
    },
    Chain(&'a [u8]),
    Payload(&'a [u8]),
    /// Core's clock, seconds.
    Now(u64),
    /// Another fact (a key this frame vocabulary does not name).
    Fact,
    /// A record this vocabulary does not name for a frame.
    Other,
    /// The framing (or a head or fact body) is broken here; the walk ends.
    Malformed,
}

impl<'a> FrameIn<'a> {
    /// Every record in order, duplicates included.
    pub fn records(&self) -> impl Iterator<Item = FrameRecord<'a>> + use<'a> {
        let mut broken = false;
        walk(self.0).map_while(move |rec| {
            if broken {
                return None;
            }
            let rec = rec.ok().and_then(|(t, b)| frame_record(t, b));
            broken = rec.is_none();
            Some(rec.unwrap_or(FrameRecord::Malformed))
        })
    }
}

fn frame_record(t: u16, b: &[u8]) -> Option<FrameRecord<'_>> {
    use zerocopy::FromBytes as _;
    Some(match t {
        atag::FR_HEAD => {
            let h = wire::FrameRec::read_from_bytes(b).ok()?;
            FrameRecord::Head {
                last: h.flags & wire::FRAME_LAST != 0,
                known: h.flags & !wire::FRAME_LAST == 0 && h._r == 0,
            }
        }
        atag::FR_CHAIN => FrameRecord::Chain(b),
        atag::FR_PAYLOAD => FrameRecord::Payload(b),
        tag::FACT => match FactRec::read_from_bytes(b).ok()? {
            f if f.key == wire::F_NOW_S => FrameRecord::Now(f.value),
            _ => FrameRecord::Fact,
        },
        _ => FrameRecord::Other,
    })
}

#[cfg(test)]
mod outbound_records_tests {
    use super::*;
    use crate::records::{PairRec, RecHead};
    use zerocopy::IntoBytes as _;

    /// One framed record: head, body, zero padding to 8.
    fn rec(out: &mut Vec<u8>, tag: u16, body: &[u8]) {
        let len = u32::try_from(body.len()).expect("a short body");
        out.extend_from_slice(RecHead { tag, _r: 0, len }.as_bytes());
        out.extend_from_slice(body);
        out.resize(out.len().next_multiple_of(8), 0);
    }

    #[test]
    fn an_outbound_request_surfaces_a_non_utf8_scope_and_a_framing_fault() {
        let mut bytes = Vec::new();
        rec(&mut bytes, atag::O_METHOD, b"POST");
        rec(&mut bytes, atag::O_URL, b"https://up.example/t");
        rec(&mut bytes, atag::O_SCOPE, b"read \xff");
        rec(&mut bytes, atag::O_CALLER_GRANT, b"grant");
        // A head that runs past the bytes: the request's framing is broken here.
        bytes.extend_from_slice(
            RecHead {
                tag: atag::O_BODY_SHA256,
                _r: 0,
                len: 32,
            }
            .as_bytes(),
        );
        let view = OutboundIn::at(&bytes);
        // The typed accessors answer what they can (a non-UTF-8 scope reads as absent) ...
        assert_eq!(view.method(), "POST");
        assert_eq!(view.scope(), None);
        // ... and the walk shows the plugin every record as sent, then where the framing broke.
        let walked: Vec<_> = view.records().collect();
        assert_eq!(
            walked,
            [
                OutboundRecord::Method(b"POST"),
                OutboundRecord::Url(b"https://up.example/t"),
                OutboundRecord::Scope(b"read \xff"),
                OutboundRecord::CallerGrant(b"grant"),
                OutboundRecord::Malformed,
            ]
        );
    }

    #[test]
    fn an_outbound_walk_names_every_record_and_keeps_duplicates() {
        let mut bytes = Vec::new();
        let mut pair = Vec::new();
        pair.extend_from_slice(PairRec { name_len: 1, _r: 0 }.as_bytes());
        pair.extend_from_slice(b"ab");
        let fact = FactRec {
            key: wire::F_NOW_S,
            _r: 0,
            value: 7,
        };
        rec(&mut bytes, tag::PAIR, &pair);
        rec(&mut bytes, atag::O_CALLER_CRED, &pair);
        rec(&mut bytes, atag::O_BODY_SHA256, &[9; 32]);
        rec(&mut bytes, atag::O_SCOPE, b"a");
        rec(&mut bytes, atag::O_SCOPE, b"b");
        rec(&mut bytes, tag::FACT, fact.as_bytes());
        rec(&mut bytes, atag::L_USERNAME, b"not an outbound record");
        let walked: Vec<_> = OutboundIn::at(&bytes).records().collect();
        assert_eq!(
            walked,
            [
                OutboundRecord::Header(&pair),
                OutboundRecord::CallerCred(&pair),
                OutboundRecord::BodySha256(&[9; 32]),
                OutboundRecord::Scope(b"a"),
                OutboundRecord::Scope(b"b"),
                OutboundRecord::Fact(fact.as_bytes()),
                OutboundRecord::Other,
            ]
        );
    }
}
