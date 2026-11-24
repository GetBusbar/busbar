// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth adapter: `AuthPort` over the auth kind's `Proxy` (IF §11.3, §8.3).
//!
//! Each verify invocation makes exactly one plugin call. Sync verification returns inline; verify_io
//! (D-AUTH-VERIFY-IO) encodes its request before it awaits the plugin. The kernel owns lookup, refresh and
//! replay.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use busbar_contract::secure::SecureVec;
use busbar_plugin_abi::auth::{self as abi, tag as t, AuthReq};
use busbar_plugin_abi::fail::{fact, failed, refused, CallError, FaultReason};
use busbar_plugin_abi::host_side::answer::Answer;
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_plugin_abi::host_side::driver::{Driver, Instance};
use busbar_plugin_abi::host_side::needs::Needs;
use busbar_plugin_abi::host_side::out_bufs::{sync_out, BufQueues, HostOut};
use busbar_plugin_abi::host_side::scrub::{fail_text, Scrub};
#[cfg(test)]
use busbar_plugin_abi::records::Reply;
use busbar_plugin_abi::records::{tag, FactRec, Full, RecErr, Records, Writer};
use busbar_plugin_abi::types::{Bytes, Slice, Status, Str};

use crate::call::kinds::auth::Proxy;
use crate::call::Mono;
use crate::instance::ErrorBook;
use busbar_ports::auth::{
    decode_login_identity, decode_respond_ok, decode_verify_ok, AuthIn, AuthPort, FrameIn,
    FrameOut, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut, UpstreamIn, Verify,
    VerifyAnswer, VerifyOk,
};
use busbar_ports::codec::auth as enc;
use busbar_ports::PluginCode;
use busbar_ports::{CallCx, PortError};

/// The auth port over one instance's proxy.
pub struct AuthAdapter<N: Needs> {
    proxy: Proxy,
    metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    needs: Arc<N>,
    /// The header fields of the image's D_CARRIER items, lowercase (1.6.0: D_CARRIER is the only source).
    cred_headers: Box<[Box<str>]>,
    /// D_ISSUED_KIND, if declared.
    issued_kind: Option<Box<str>>,
    /// D_BODY_MAX, if declared: the most body bytes the image's credential covers.
    body_max: Option<u64>,
    /// D_CHALLENGE, if declared (1.6 growth).
    challenge: Option<Box<str>>,
    /// D_CARRIER* (1.6 growth).
    carriers: Box<[busbar_ports::auth::DeclaredCarrier]>,
    /// D_RESPONDER, if declared (A4): the method bits on which this responder may answer RSP_STATUS.
    responder: Option<u32>,
    errors: &'static ErrorBook,
    /// The undeclared-ERROR WARN latch (`ErrorBook::resolve`).
    undeclared: AtomicBool,
}

impl<N: Needs> AuthAdapter<N> {
    /// `describe` = the image's describe records (D_ISSUED_KIND?, D_ISSUED_SHAPE?,
    /// D_BODY_MAX?, D_CHALLENGE?, D_CARRIER*, D_RESPONDER?);
    pub fn new(
        proxy: Proxy,
        needs: Arc<N>,
        describe: Records<'_>,
        errors: &'static ErrorBook,
    ) -> Result<Self, RecErr> {
        refuse_retired(describe)?;
        let issued_kind = enc::decode_issued_shape(describe)?.map(|(kind, _)| kind);
        let body_max = decode_body_max(describe, proxy.instance().facts)?;
        let challenge = decode_challenge(describe)?;
        let carriers = decode_carriers(describe)?;
        let cred_headers = header_carriers(&carriers);
        let responder = decode_responder(describe)?;
        Ok(AuthAdapter {
            proxy,
            metrics: None,
            needs,
            cred_headers,
            issued_kind,
            body_max,
            challenge,
            carriers,
            responder,
            errors,
            undeclared: AtomicBool::new(false),
        })
    }

    pub(crate) fn recording(
        mut self,
        metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    ) -> Self {
        self.metrics = metrics;
        self
    }
    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    fn inst(&self) -> &Instance {
        self.proxy.instance()
    }

    /// The `PortError` of a REFUSED or FAILED answer: scrubbed text, the FAILED facts, the resolved ERROR.
    fn plugin_error(&self, a: &Answer<'_>) -> PortError {
        let (code, text) = a.fail().unwrap_or((0, ""));
        let error = self.errors.resolve(a.fail_error(), &self.undeclared);
        plugin_error(
            a.status,
            code,
            text,
            a.fail_fact(fact::FACT_RETRY_AFTER_S),
            a.fail_fact(fact::FACT_BACKEND_STATUS),
            error,
            &self.inst().scrub,
        )
    }

    /// One verify / verify_io answer, as what it asks of the adapter next.
    /// `method` = the head's method: a responder may answer RSP_STATUS only for a method in its D_RESPONDER mask.
    fn said(
        &self,
        a: Result<Answer<'_>, CallError>,
        method: &str,
    ) -> Result<VerifyAnswer, PortError> {
        self.said_bit(a, busbar_contract::route::method_bit(method))
    }

    /// [`Self::said`] over the head method's route bit, which a verify_io chain reads before it awaits (no
    /// request view is held across the await).
    fn said_bit(
        &self,
        a: Result<Answer<'_>, CallError>,
        method_bit: u32,
    ) -> Result<VerifyAnswer, PortError> {
        let a = a.map_err(PortError::Call)?;
        if a.status == Status::OK {
            let value = if let Some(mask) = self.responder {
                let result =
                    decode_respond_ok(a.records(), mask & method_bit != 0).map_err(fault)?;
                VerifyAnswer::Responded(result)
            } else {
                match decode_verify_ok(a.records()).map_err(fault)? {
                    VerifyOk::Identity(id) => VerifyAnswer::Identity(id),
                    VerifyOk::IssuedWanted(id) => VerifyAnswer::IssuedWanted(id),
                }
            };
            return super::accepted(&a, self.metrics.as_deref(), value);
        }
        if a.status == Status::REFUSED {
            let (code, text) = a.fail().unwrap_or((0, ""));
            return match verify_refusal(code, text, &self.inst().scrub) {
                Ok(v) => Ok(v),
                Err(PortError::Refused { code, text, .. }) => Err(PortError::Refused {
                    code,
                    text,
                    error: self.errors.resolve(a.fail_error(), &self.undeclared),
                }),
                Err(e) => Err(e),
            };
        }
        Err(self.plugin_error(&a))
    }

    /// The sync verify, inline on the thread-local sync buffers (no shared buffer, no box).
    fn verify_sync(
        &self,
        at: Mono,
        req: &AuthReq<'_>,
        method: &str,
    ) -> Result<VerifyAnswer, PortError> {
        sync_out(self.inst().max_out, |out| {
            self.said(self.proxy.verify(out, at, req), method)
        })
    }

    /// One verify_io chain over an encoded request (D-AUTH-VERIFY-IO). `method_bit` = the head method's
    /// route bit, read before the request was encoded.
    async fn verify_chain(
        &self,
        cx: CallCx,
        req: HostOut,
        method_bit: u32,
    ) -> Result<VerifyAnswer, PortError> {
        let inst = self.inst();
        let mut drv = Driver::new(&*self.needs, caller(inst, cx));
        let owned = self
            .proxy
            .verify_io(&mut drv, crate::call::at(&cx), req)
            .await
            .map_err(PortError::Call)?;
        self.said_bit(Ok(owned.answer()), method_bit)
    }
}

impl<N: Needs> AuthPort for AuthAdapter<N> {
    fn facts(&self) -> u64 {
        self.inst().facts
    }

    fn cred_headers(&self) -> &[Box<str>] {
        &self.cred_headers
    }

    fn challenge(&self) -> Option<&str> {
        self.challenge.as_deref()
    }

    fn carriers(&self) -> &[busbar_ports::auth::DeclaredCarrier] {
        &self.carriers
    }

    fn responder(&self) -> Option<u32> {
        self.responder
    }

    fn body_max(&self) -> Option<u64> {
        self.body_max
    }

    fn issued_kind(&self) -> Option<&str> {
        self.issued_kind.as_deref()
    }

    fn verify<'a>(&'a self, cx: CallCx, req: &AuthIn<'_>, issued: Option<&[u8]>) -> Verify<'a> {
        let methods = self.inst().methods;
        if methods & abi::M_VERIFY != 0 {
            let flags = if issued.is_some() {
                abi::REQ_ISSUED_LOOKED_UP
            } else {
                0
            };
            return Verify::Done(self.verify_sync(
                crate::call::at(&cx),
                &view(req, issued.unwrap_or_default(), flags),
                req.method,
            ));
        }
        if methods & abi::M_VERIFY_IO == 0 {
            return Verify::Done(Err(PortError::Call(CallError::NotDeclared)));
        }
        // D-AUTH-VERIFY-IO: the request (with Q_ISSUED after a lookup) is encoded here, before the box, so no
        // request view is held across the await.
        let method_bit = busbar_contract::route::method_bit(req.method);
        let first = chain_req(self.inst().max_out, &Io { req, issued });
        Verify::Io(Box::pin(async move {
            self.verify_chain(cx, first?, method_bit).await
        }))
    }

    fn login<'a>(
        &'a self,
        cx: CallCx,
        step: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
        let inst = self.inst();
        let (code, offered) = match step {
            LoginIn::Begin { .. } => (abi::LOGIN_BEGIN, abi::FB_LOGIN_REDIRECT),
            LoginIn::Complete { .. } => (abi::LOGIN_COMPLETE, abi::FB_LOGIN_REDIRECT),
            LoginIn::Credential { .. } => (abi::LOGIN_CREDENTIAL, abi::FB_LOGIN_CREDENTIAL),
        };
        // A step the declared login kind does not offer is never sent (§8.3 round 8).
        if inst.methods & abi::M_LOGIN == 0 || inst.facts & offered == 0 {
            return Box::pin(core::future::ready(Err(unsupported(
                "this auth instance does not offer that login step",
            ))));
        }
        let connect = matches!(
            step,
            LoginIn::Complete {
                connect: Some(_),
                ..
            }
        );
        let req = chain_req(inst.max_out, &Login(&step));
        Box::pin(async move {
            let req = req?;
            let inst = self.inst();
            let mut drv = Driver::new(&*self.needs, caller(inst, cx));
            let owned = self
                .proxy
                .login(&mut drv, crate::call::at(&cx), req, code)
                .await
                .map_err(PortError::Call)?;
            let a = owned.answer();
            if a.status != Status::OK {
                return Err(self.plugin_error(&a));
            }
            let value = decode_login(code, connect, a.records()).map_err(fault)?;
            super::accepted(&a, self.metrics.as_deref(), value)
        })
    }

    fn outbound<'a>(
        &'a self,
        cx: CallCx,
        req: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
        let inst = self.inst();
        if inst.methods & abi::M_OUTBOUND == 0 {
            return Box::pin(core::future::ready(Err(PortError::Call(
                CallError::NotDeclared,
            ))));
        }
        let framed = req.framed;
        let req = chain_req(inst.max_out, &Outbound(req));
        Box::pin(async move {
            let req = req?;
            let inst = self.inst();
            let mut drv = Driver::new(&*self.needs, caller(inst, cx));
            let owned = self
                .proxy
                .outbound(&mut drv, crate::call::at(&cx), req)
                .await
                .map_err(PortError::Call)?;
            let a = owned.answer();
            if a.status != Status::OK {
                return Err(self.plugin_error(&a));
            }
            let value = decode_outbound(a.records(), framed).map_err(fault)?;
            super::accepted(&a, self.metrics.as_deref(), value)
        })
    }

    fn frame<'a>(
        &'a self,
        cx: CallCx,
        req: &'a FrameIn<'a>,
    ) -> BoxFut<'a, Result<FrameOut, PortError>> {
        let inst = self.inst();
        if inst.methods & abi::M_FRAME == 0 {
            return Box::pin(core::future::ready(Err(PortError::Call(
                CallError::NotDeclared,
            ))));
        }
        let payload_len = req.payload.len();
        let req = chain_req(inst.max_out, &Frame(req));
        Box::pin(async move {
            let req = req?;
            let inst = self.inst();
            let mut drv = Driver::new(&*self.needs, caller(inst, cx));
            let owned = self
                .proxy
                .frame(&mut drv, crate::call::at(&cx), req)
                .await
                .map_err(PortError::Call)?;
            let a = owned.answer();
            if a.status != Status::OK {
                return Err(self.plugin_error(&a));
            }
            let value = enc::decode_frame(a.records(), payload_len).map_err(fault)?;
            super::accepted(&a, self.metrics.as_deref(), value)
        })
    }

    fn refresh<'a>(&'a self, cx: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
        let inst = self.inst();
        if inst.methods & abi::M_REFRESH == 0 {
            return Box::pin(core::future::ready(Err(PortError::Call(
                CallError::NotDeclared,
            ))));
        }
        let req = chain_req(inst.max_out, &Nothing);
        Box::pin(async move {
            let req = req?;
            let inst = self.inst();
            let mut drv = Driver::new(&*self.needs, caller(inst, cx));
            let owned = self
                .proxy
                .refresh(&mut drv, crate::call::at(&cx), req)
                .await
                .map_err(PortError::Call)?;
            let a = owned.answer();
            if a.status != Status::OK {
                return Err(self.plugin_error(&a));
            }
            let value = decode_refresh(a.records()).map_err(fault)?;
            super::accepted(&a, self.metrics.as_deref(), value)
        })
    }

    fn serve<'a>(
        &'a self,
        cx: CallCx,
        req: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>> {
        let inst = self.inst();
        // FB_PROVISION only; otherwise refused without a call (§11.3 round 29).
        if inst.methods & abi::M_SERVE == 0 || inst.facts & abi::FB_PROVISION == 0 {
            return Box::pin(core::future::ready(Err(unsupported(
                "this auth instance does not serve provisioning",
            ))));
        }
        let req = chain_req(inst.max_out, &Serve(req));
        Box::pin(async move {
            let req = req?;
            let inst = self.inst();
            let mut drv = Driver::new(&*self.needs, caller(inst, cx));
            let owned = self
                .proxy
                .serve(&mut drv, crate::call::at(&cx), req)
                .await
                .map_err(PortError::Call)?;
            let a = owned.answer();
            if a.status != Status::OK {
                return Err(self.plugin_error(&a));
            }
            let value = enc::decode_serve(&a).map_err(fault)?;
            super::accepted(&a, self.metrics.as_deref(), value)
        })
    }
}

/// The caller of one call on this instance, borrowed from it (§10.3 round 14: plain stores, no refcount RMW).
/// `chain` is overwritten by `Driver::new`; a sync call carries 0.
fn caller(inst: &Instance, cx: CallCx) -> Caller<'_> {
    Caller {
        plugin: inst.identity.as_ref(),
        kind: inst.kind,
        name: inst.name.as_ref(),
        instance: inst.id,
        slot: inst.slot,
        chain: 0,
        deadline: cx.deadline,
        stack: cx.stack,
        out_of_process: false,
        mono_ns: cx.mono_ns,
        limits: inst.limits,
    }
}

/// The verify view of a port request (§8.3 AuthReq).
fn view<'r>(req: &'r AuthIn<'r>, issued: &'r [u8], flags: u32) -> AuthReq<'r> {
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

/// One request encoding (§8.8), written into the chain's request buffer.
trait Encode {
    fn encode<W: Writer>(&self, w: &mut W) -> Result<(), Full>;
}

/// The verify_io request (D-AUTH-VERIFY-IO): `encode_verify_io`, with Q_ISSUED right before the closing
/// FACT(F_NOW_S) on the second call after an ISSUED_WANTED lookup.
struct Io<'r> {
    req: &'r AuthIn<'r>,
    issued: Option<&'r [u8]>,
}
impl Encode for Io<'_> {
    fn encode<W: Writer>(&self, w: &mut W) -> Result<(), Full> {
        enc::encode_verify_io(w, self.req, self.issued)
    }
}

struct Login<'r>(&'r LoginIn<'r>);
impl Encode for Login<'_> {
    fn encode<W: Writer>(&self, w: &mut W) -> Result<(), Full> {
        enc::encode_login(w, self.0)
    }
}

struct Outbound<'r>(&'r UpstreamIn<'r>);
impl Encode for Outbound<'_> {
    fn encode<W: Writer>(&self, w: &mut W) -> Result<(), Full> {
        enc::encode_outbound(w, self.0)
    }
}

struct Serve<'r>(&'r ServeIn<'r>);
impl Encode for Serve<'_> {
    fn encode<W: Writer>(&self, w: &mut W) -> Result<(), Full> {
        enc::encode_serve(w, self.0)
    }
}

struct Frame<'r>(&'r FrameIn<'r>);
impl Encode for Frame<'_> {
    fn encode<W: Writer>(&self, w: &mut W) -> Result<(), Full> {
        enc::encode_frame(w, self.0)
    }
}

/// `refresh` takes no request records.
struct Nothing;
impl Encode for Nothing {
    fn encode<W: Writer>(&self, _: &mut W) -> Result<(), Full> {
        Ok(())
    }
}

/// The chain's request buffer with `e` written into it. Done synchronously, before any box is built, so no
/// request view is held across an await.
fn chain_req(max_out: usize, e: &impl Encode) -> Result<HostOut, PortError> {
    let mut req = BufQueues::global().acquire(max_out);
    e.encode(&mut req).map_err(|_| over_max_out())?;
    Ok(req)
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
/// loader refuses.
pub fn decode_responder(describe: Records<'_>) -> Result<Option<u32>, RecErr> {
    let mut stated: Option<u32> = None;
    let mut reads_credentials = false;
    for rec in describe {
        let rec = rec?;
        match rec.tag {
            t::D_CARRIER => reads_credentials = true,
            t::D_RESPONDER => {
                let mask = rec.pod::<busbar_plugin_abi::records::MaskRec>()?.mask;
                let methods = u32::try_from(mask).map_err(|_| RecErr::Size)?;
                if stated.is_some()
                    || methods == 0
                    || methods & !busbar_contract::route::METHOD_ANY != 0
                {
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

/// The header fields an image reads a credential from: the DC_FIELD of every header D_CARRIER it declares (proof
/// carriers included: a proof is withheld from planes like a credential), once each, in declared order. Every
/// core reader of `cred_headers` (strip set, verdict cache key, head scans) reads these (1.6.0: D_CARRIER only).
pub fn header_carriers(carriers: &[busbar_ports::auth::DeclaredCarrier]) -> Box<[Box<str>]> {
    let mut names: Vec<Box<str>> = Vec::new();
    for carrier in carriers
        .iter()
        .filter(|c| c.place == busbar_ports::auth::CarrierPlace::Header)
    {
        if !names.iter().any(|n| **n == *carrier.field) {
            names.push(carrier.field.clone());
        }
    }
    names.into()
}

/// The most D_CARRIER items one image states (busbar-plugin-abi auth `D_CARRIER`: at most 16).
const MAX_CARRIERS: usize = 16;

/// D_CARRIER* (1.6 growth, E01): CarrierRec { place CF_HEADER | CF_QUERY | CF_COOKIE, flags CF_PROOF? } + nested
/// DC_FIELD (lowercase `[a-z0-9_-]{1,128}`, exactly one, first) and DC_SCHEME? (`[A-Za-z0-9._-]{1,32}`). At most
/// 16, one per (place, field). Any other shape is a describe the loader refuses.
pub fn decode_carriers(
    describe: Records<'_>,
) -> Result<Box<[busbar_ports::auth::DeclaredCarrier]>, RecErr> {
    use busbar_ports::auth::DeclaredCarrier;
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
) -> Result<busbar_ports::auth::DeclaredCarrier, RecErr> {
    use busbar_ports::auth::{CarrierPlace, DeclaredCarrier};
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
        let bound: busbar_plugin_abi::records::U64Rec = rec.pod()?;
        if stated.is_some() || facts & abi::FB_NEEDS_BODY == 0 {
            return Err(RecErr::Size);
        }
        stated = Some(bound.value);
    }
    Ok(stated)
}

/// A login OK answer for `step` (§8.3): BEGIN = REDIRECT then STATE; COMPLETE = GRANT for a caller connection
/// (L_CONNECT), else ID_*; CREDENTIAL = ID_*.
pub fn decode_login(step: u32, connect: bool, records: Records<'_>) -> Result<LoginAnswer, RecErr> {
    if step == abi::LOGIN_BEGIN {
        let mut url: Option<&str> = None;
        let mut state: Option<&[u8]> = None;
        for rec in records {
            let rec = rec?;
            match rec.tag {
                tag::METRIC => {}
                t::REDIRECT if url.is_none() => url = Some(rec.text()?),
                t::STATE if url.is_some() && state.is_none() => state = Some(rec.body),
                other => return Err(RecErr::Unknown(other)),
            }
        }
        return match (url, state) {
            (Some(url), Some(state)) => Ok(LoginAnswer::Redirect {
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
                tag::METRIC => {}
                t::GRANT if grant.is_none() => grant = Some(rec.body),
                other => return Err(RecErr::Unknown(other)),
            }
        }
        return grant
            .map(|g| LoginAnswer::Grant(SecureVec::from(g)))
            .ok_or(RecErr::Truncated);
    }
    decode_login_identity(records).map(LoginAnswer::Identity)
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
            tag::METRIC => {}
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
                out.chain_seed = Some(enc::chain_state(rec.body)?);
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
            tag::METRIC => {}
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

/// A malformed answer is the plugin breaking the contract: FAULT (§3).
fn fault(e: RecErr) -> PortError {
    PortError::Call(CallError::Fault(match e {
        RecErr::Unknown(tag) => FaultReason::UnknownTag(tag),
        other => FaultReason::BadRecords(other),
    }))
}

/// The request did not fit the instance's max_out (a request core cannot send; retrying does not help).
fn over_max_out() -> PortError {
    PortError::Failed {
        code: failed::F_LIMIT,
        text: Box::from("the request exceeds the instance's max_out"),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

/// A method or step this instance does not offer, refused by core without a call.
fn unsupported(what: &'static str) -> PortError {
    PortError::Refused {
        code: refused::R_UNSUPPORTED,
        text: Box::from(what),
        error: None,
    }
}

/// Decodes the raw refusal. KEYS_STALE remains a host-policy input; unsupported is a port error.
pub fn verify_refusal(code: u32, text: &str, scrub: &Scrub) -> Result<VerifyAnswer, PortError> {
    match code {
        abi::NOT_MINE => Ok(VerifyAnswer::NotMine),
        abi::KEYS_STALE => Ok(VerifyAnswer::KeysStale),
        refused::R_UNSUPPORTED => Err(plugin_error(
            Status::REFUSED,
            code,
            text,
            None,
            None,
            None,
            scrub,
        )),
        _ => Ok(rejected(code, text, scrub)),
    }
}

/// `VerifyAnswer::Refused` with the plugin's text scrubbed, then cut (§12.16, `scrub::fail_text`): one lock-free
/// snapshot read and one scan, the B-SYNC REFUSED arm's whole text path.
pub fn rejected(code: u32, text: &str, scrub: &Scrub) -> VerifyAnswer {
    VerifyAnswer::Refused {
        code,
        text: Box::from(&*fail_text(scrub, text)),
    }
}

/// The one REFUSED/FAILED mapping (IF §11.3 round 21/34): the text is always `scrub::fail_text`'s; FAILED carries
/// the backend's Retry-After and status facts; any other status is a FAULT.
pub fn plugin_error(
    status: Status,
    code: u32,
    text: &str,
    retry_after_s: Option<u64>,
    backend_status: Option<u64>,
    error: Option<PluginCode>,
    scrub: &Scrub,
) -> PortError {
    let shown = || -> Box<str> { Box::from(&*fail_text(scrub, text)) };
    if status == Status::REFUSED {
        return PortError::Refused {
            code,
            text: shown(),
            error,
        };
    }
    if status == Status::FAILED {
        return PortError::Failed {
            code,
            text: shown(),
            retry_after_s,
            backend_status,
            error,
        };
    }
    PortError::Call(CallError::Fault(FaultReason::BadStatus(status.0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_stale_is_a_raw_answer_without_a_refresh() {
        assert!(matches!(
            verify_refusal(abi::KEYS_STALE, "kid k9", &Scrub::new()),
            Ok(busbar_ports::auth::VerifyAnswer::KeysStale)
        ));
    }

    struct Marker;
    impl Encode for Marker {
        fn encode<W: Writer>(&self, w: &mut W) -> Result<(), Full> {
            w.put_text(tag::TEXT, "marker")
        }
    }

    /// `chain_req` writes the encoder into a pooled buffer (it was a `todo!()` panic on the first auth call).
    #[test]
    fn chain_req_writes_the_encoded_records() {
        let req = chain_req(4096, &Marker).expect("fits max_out");
        assert!(req.bytes().windows(6).any(|w| w == b"marker"));
        assert!(chain_req(4096, &Nothing).expect("empty").bytes().is_empty());
    }

    fn auth_in<'a>(headers: &'a [busbar_plugin_abi::types::Pair<'a>]) -> AuthIn<'a> {
        AuthIn {
            method: "POST",
            path: "/v1/x",
            query: "a=1",
            authority: "gw.example",
            headers,
            peer: "10.0.0.1:443",
            tls_peer_cert: b"cert",
            body: b"{}",
            now_s: 1_700_000_000,
        }
    }

    // D-AUTH-VERIFY-IO: the verify_io chain request is `encode_verify_io` byte for byte; the second request,
    // after an ISSUED_WANTED lookup, is the first with Q_ISSUED right before FACT(F_NOW_S).
    #[test]
    fn the_verify_io_request_is_the_encoded_request_and_q_issued_sits_before_the_clock() {
        let req = auth_in(&[]);
        let first = chain_req(
            4096,
            &Io {
                req: &req,
                issued: None,
            },
        )
        .expect("fits max_out");
        let mut direct = Reply::new();
        enc::encode_verify_io(&mut direct, &req, None).unwrap();
        assert_eq!(first.bytes(), direct.as_bytes());

        let again = chain_req(
            4096,
            &Io {
                req: &req,
                issued: Some(b"AKIDSECRET"),
            },
        )
        .expect("fits max_out");
        let tags: Vec<u16> = Records::new(again.bytes())
            .map(|r| r.expect("a record").tag)
            .collect();
        let n = tags.len();
        assert_eq!(&tags[n - 2..], &[t::Q_ISSUED, tag::FACT]);
        let issued = Records::new(again.bytes())
            .map(|r| r.expect("a record"))
            .find(|r| r.tag == t::Q_ISSUED)
            .expect("Q_ISSUED");
        assert_eq!(issued.body, b"AKIDSECRET");
        // Without a lookup the request has no Q_ISSUED at all.
        assert!(Records::new(first.bytes())
            .map(|r| r.expect("a record").tag)
            .all(|tag| tag != t::Q_ISSUED));
    }

    fn recs(w: &Reply) -> Records<'_> {
        Records::new(w.as_bytes())
    }

    fn body_max_rec(w: &mut Reply, value: u64) {
        w.put_pod(t::D_BODY_MAX, &busbar_plugin_abi::records::U64Rec { value })
            .unwrap();
    }

    // Signed ingress: the bound a signed route reads its body under is the image's own
    // statement, read once at describe.
    #[test]
    fn the_stated_body_bound_is_read_from_the_describe() {
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 0, "webhook-signature", None);
        body_max_rec(&mut w, 1_048_576);
        assert_eq!(
            decode_body_max(recs(&w), abi::FB_NEEDS_BODY),
            Ok(Some(1_048_576))
        );
    }

    // An image that states none verifies no signed route: nothing is assumed for it.
    #[test]
    fn an_image_that_states_no_body_bound_has_none() {
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 0, "authorization", None);
        assert_eq!(decode_body_max(recs(&w), abi::FB_NEEDS_BODY), Ok(None));
        assert_eq!(decode_body_max(recs(&w), 0), Ok(None));
    }

    // A bound from an image that is never handed the body would be a bound on nothing.
    #[test]
    fn a_body_bound_without_the_body_fact_is_refused() {
        let mut w = Reply::new();
        body_max_rec(&mut w, 4096);
        assert!(decode_body_max(recs(&w), 0).is_err());
        assert!(decode_body_max(recs(&w), abi::FB_NEEDS_BODY_HASH).is_err());
    }

    #[test]
    fn a_body_bound_stated_twice_or_malformed_is_refused() {
        let mut twice = Reply::new();
        body_max_rec(&mut twice, 4096);
        body_max_rec(&mut twice, 8192);
        assert!(decode_body_max(recs(&twice), abi::FB_NEEDS_BODY).is_err());
        let mut text = Reply::new();
        text.put_text(t::D_BODY_MAX, "4096").unwrap();
        assert!(decode_body_max(recs(&text), abi::FB_NEEDS_BODY).is_err());
    }

    fn put_fact(w: &mut Reply, key: u32, value: u64) {
        w.put_fact(key, value).unwrap();
    }

    // C-SCRUB-CUT, auth adapter: a REFUSED/FAILED text is scrubbed, then cut to 512 bytes, before it is a
    // PortError text; a short clean text passes unchanged.
    #[test]
    fn port_error_text_is_scrubbed_then_cut() {
        let scrub = Scrub::new();
        scrub.register(1, &[b"sk-live-0123456789"]);
        let e = plugin_error(
            Status::REFUSED,
            7,
            "bad key sk-live-0123456789 here",
            None,
            None,
            None,
            &scrub,
        );
        let PortError::Refused { code, text, error } = e else {
            panic!("not Refused")
        };
        assert_eq!((code, error), (7, None));
        assert!(!text.contains("sk-live-0123456789"), "{text}");
        assert!(text.contains("***"), "{text}");
        let long = "x".repeat(600);
        let e = plugin_error(Status::FAILED, 1, &long, None, None, None, &scrub);
        let PortError::Failed { text, .. } = e else {
            panic!("not Failed")
        };
        assert_eq!(text.len(), 512);
        let sixty = "y".repeat(60);
        let e = plugin_error(Status::REFUSED, 1, &sixty, None, None, None, &scrub);
        assert!(matches!(e, PortError::Refused { ref text, .. } if **text == *sixty));
    }

    // C-FAIL-FACTS, auth adapter: FAILED carries the backend's Retry-After and status facts and the resolved
    // ERROR; REFUSED carries no fact; any other status is a FAULT.
    #[test]
    fn failed_carries_the_facts_refused_does_not() {
        let scrub = Scrub::new();
        let code = PluginCode {
            plugin: "auth-oidc",
            number: 12,
        };
        let e = plugin_error(
            Status::FAILED,
            failed::F_UNAVAILABLE,
            "down",
            Some(30),
            Some(503),
            Some(code),
            &scrub,
        );
        assert_eq!(
            e,
            PortError::Failed {
                code: failed::F_UNAVAILABLE,
                text: Box::from("down"),
                retry_after_s: Some(30),
                backend_status: Some(503),
                error: Some(code),
            }
        );
        let e = plugin_error(
            Status::REFUSED,
            abi::SECURITY_CHECK,
            "nonce",
            Some(30),
            None,
            None,
            &scrub,
        );
        assert_eq!(
            e,
            PortError::Refused {
                code: abi::SECURITY_CHECK,
                text: Box::from("nonce"),
                error: None
            }
        );
        let e = plugin_error(Status::OK, 0, "", None, None, None, &scrub);
        assert_eq!(
            e,
            PortError::Call(CallError::Fault(FaultReason::BadStatus(0)))
        );
    }

    #[test]
    fn refused_verify_codes_map_to_verdicts() {
        let scrub = Scrub::new();
        assert!(matches!(
            verify_refusal(abi::NOT_MINE, "", &scrub),
            Ok(VerifyAnswer::NotMine)
        ));
        assert!(matches!(
            verify_refusal(abi::KEYS_STALE, "kid", &scrub),
            Ok(VerifyAnswer::KeysStale)
        ));
        let text = "z".repeat(60);
        match verify_refusal(abi::BAD_CREDENTIAL, &text, &scrub) {
            Ok(VerifyAnswer::Refused { code, text: got }) => {
                assert_eq!(code, abi::BAD_CREDENTIAL);
                assert_eq!(*got, *text);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            verify_refusal(abi::SECURITY_CHECK, "", &scrub),
            Ok(VerifyAnswer::Refused {
                code: abi::SECURITY_CHECK,
                ..
            })
        ));
        // R_UNSUPPORTED is a port refusal, never a verdict (C-CRYPTO-SELFTEST (f)).
        assert_eq!(
            verify_refusal(refused::R_UNSUPPORTED, "no HMAC_SHA384", &scrub).unwrap_err(),
            PortError::Refused {
                code: refused::R_UNSUPPORTED,
                text: Box::from("no HMAC_SHA384"),
                error: None,
            }
        );
    }

    #[test]
    fn a_malformed_answer_is_a_fault() {
        assert_eq!(
            fault(RecErr::Unknown(t::GRANT)),
            PortError::Call(CallError::Fault(FaultReason::UnknownTag(t::GRANT)))
        );
        assert_eq!(
            fault(RecErr::Utf8),
            PortError::Call(CallError::Fault(FaultReason::BadRecords(RecErr::Utf8)))
        );
    }

    /// 1.6.0 (D9): the old request-header item (0x0180) is retired: a describe stating it, in any shape and
    /// beside any other item, is refused, never read; one stating D_CARRIER alone passes.
    #[test]
    fn a_describe_stating_a_retired_auth_item_is_refused() {
        const RETIRED_CRED_HEADER: u16 = 0x0180;
        for name in ["authorization", "Authorization", "", "x api"] {
            let mut w = Reply::new();
            w.put_text(t::D_OUTBOUND_STYLE, "style-x").unwrap();
            w.put_text(RETIRED_CRED_HEADER, name).unwrap();
            assert_eq!(
                refuse_retired(recs(&w)).unwrap_err(),
                RecErr::Unknown(RETIRED_CRED_HEADER),
                "{name:?}"
            );
        }
        for &retired in abi::RETIRED_TAGS {
            let mut w = Reply::new();
            w.put(retired, b"").unwrap();
            assert_eq!(
                refuse_retired(recs(&w)).unwrap_err(),
                RecErr::Unknown(retired)
            );
        }
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 0, "authorization", None);
        assert_eq!(refuse_retired(recs(&w)), Ok(()));
    }

    fn carrier(w: &mut Reply, place: u32, flags: u32, field: &str, scheme: Option<&str>) {
        let mut inner = Reply::new();
        inner.put_text(t::DC_FIELD, field).unwrap();
        if let Some(scheme) = scheme {
            inner.put_text(t::DC_SCHEME, scheme).unwrap();
        }
        w.put_pod_tail(
            t::D_CARRIER,
            &abi::CarrierRec { place, flags },
            inner.as_bytes(),
        )
        .unwrap();
    }

    #[test]
    fn the_challenge_and_carriers_an_image_declares_are_surfaced() {
        use busbar_ports::auth::{CarrierPlace, DeclaredCarrier};
        // NEEDS ARCH-E02 310: the 401 challenge and the carriers come from the bound instance's describe.
        let mut w = Reply::new();
        w.put_text(
            t::D_CHALLENGE,
            "Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource{mount}\"",
        )
        .unwrap();
        carrier(&mut w, abi::CF_HEADER, 0, "authorization", Some("DPoP"));
        carrier(&mut w, abi::CF_HEADER, abi::CF_PROOF, "dpop", None);
        carrier(&mut w, abi::CF_QUERY, 0, "access_token", None);
        assert_eq!(
            decode_challenge(recs(&w)).unwrap().as_deref(),
            Some("Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource{mount}\"")
        );
        assert_eq!(
            &*decode_carriers(recs(&w)).unwrap(),
            &[
                DeclaredCarrier {
                    place: CarrierPlace::Header,
                    field: Box::from("authorization"),
                    scheme: Some(Box::from("DPoP")),
                    proof: false,
                },
                DeclaredCarrier {
                    place: CarrierPlace::Header,
                    field: Box::from("dpop"),
                    scheme: None,
                    proof: true,
                },
                DeclaredCarrier {
                    place: CarrierPlace::Query,
                    field: Box::from("access_token"),
                    scheme: None,
                    proof: false,
                },
            ]
        );
        // An image stating neither surfaces neither.
        let mut w = Reply::new();
        w.put_text(t::D_OUTBOUND_STYLE, "style-x").unwrap();
        assert_eq!(decode_challenge(recs(&w)).unwrap(), None);
        assert!(decode_carriers(recs(&w)).unwrap().is_empty());
    }

    #[test]
    fn header_carriers_join_the_cred_headers_every_core_reader_uses() {
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 0, "authorization", Some("DPoP"));
        carrier(&mut w, abi::CF_HEADER, abi::CF_PROOF, "dpop", None);
        carrier(&mut w, abi::CF_HEADER, 0, "x-corp-key", None);
        carrier(&mut w, abi::CF_QUERY, 0, "access_token", None);
        let carriers = decode_carriers(recs(&w)).unwrap();
        let got = header_carriers(&carriers);
        assert_eq!(
            got.iter().map(|n| &**n).collect::<Vec<_>>(),
            ["authorization", "dpop", "x-corp-key"],
            "header carriers once each, proof included, a query carrier is no header"
        );
        // An image stating one header carrier reads exactly that header.
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 0, "x-api-key", None);
        let carriers = decode_carriers(recs(&w)).unwrap();
        let got = header_carriers(&carriers);
        assert_eq!(&*got, &[Box::<str>::from("x-api-key")]);
    }

    /// A4 design 3: D_RESPONDER is one non-zero mask of known method bits, on an image that reads no credential.
    #[test]
    fn a_responder_states_one_method_mask_and_reads_no_credential() {
        use busbar_contract::route::{METHOD_ANY, METHOD_OPTIONS};
        use busbar_plugin_abi::records::MaskRec;
        let mask = |w: &mut Reply, mask: u64| w.put_pod(t::D_RESPONDER, &MaskRec { mask }).unwrap();
        assert_eq!(decode_responder(recs(&Reply::new())).unwrap(), None);
        let mut w = Reply::new();
        mask(&mut w, u64::from(METHOD_OPTIONS));
        assert_eq!(decode_responder(recs(&w)).unwrap(), Some(METHOD_OPTIONS));
        // Twice; an empty mask; a bit outside the method vocabulary.
        mask(&mut w, u64::from(METHOD_OPTIONS));
        assert_eq!(decode_responder(recs(&w)).unwrap_err(), RecErr::Size);
        for bad in [0, u64::from(METHOD_ANY) + 1, 1 << 40] {
            let mut w = Reply::new();
            mask(&mut w, bad);
            assert_eq!(
                decode_responder(recs(&w)).unwrap_err(),
                RecErr::Size,
                "{bad:#x}"
            );
        }
        // A responder that states a credential header or a carrier.
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 0, "authorization", None);
        mask(&mut w, u64::from(METHOD_OPTIONS));
        assert_eq!(decode_responder(recs(&w)).unwrap_err(), RecErr::Size);
        let mut w = Reply::new();
        mask(&mut w, u64::from(METHOD_OPTIONS));
        carrier(&mut w, abi::CF_QUERY, 0, "api_key", None);
        assert_eq!(decode_responder(recs(&w)).unwrap_err(), RecErr::Size);
        // A verifier's credential items alone are not a responder's concern.
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 0, "authorization", None);
        assert_eq!(decode_responder(recs(&w)).unwrap(), None);
    }

    #[test]
    fn a_malformed_challenge_or_carrier_is_refused() {
        // Two challenges; a brace word core does not substitute; an empty text.
        let mut w = Reply::new();
        w.put_text(t::D_CHALLENGE, "Bearer").unwrap();
        w.put_text(t::D_CHALLENGE, "Bearer").unwrap();
        assert_eq!(decode_challenge(recs(&w)).unwrap_err(), RecErr::Size);
        for bad in ["Bearer realm=\"{route}\"", ""] {
            let mut w = Reply::new();
            w.put_text(t::D_CHALLENGE, bad).unwrap();
            assert_eq!(
                decode_challenge(recs(&w)).unwrap_err(),
                RecErr::Size,
                "{bad:?}"
            );
        }
        // An unknown place or flag.
        let mut w = Reply::new();
        carrier(&mut w, 4, 0, "authorization", None);
        assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Reserved);
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 2, "authorization", None);
        assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Reserved);
        // A field that is not lowercase, a scheme word with a space.
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 0, "Authorization", None);
        assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Size);
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 0, "authorization", Some("Bearer x"));
        assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Size);
        // No field.
        let mut w = Reply::new();
        w.put_pod_tail(
            t::D_CARRIER,
            &abi::CarrierRec {
                place: abi::CF_HEADER,
                flags: 0,
            },
            &[],
        )
        .unwrap();
        assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Truncated);
        // The same carrier twice; more than 16.
        let mut w = Reply::new();
        carrier(&mut w, abi::CF_HEADER, 0, "x-key", None);
        carrier(&mut w, abi::CF_HEADER, 0, "x-key", None);
        assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Size);
        let mut w = Reply::new();
        for i in 0..=MAX_CARRIERS {
            carrier(&mut w, abi::CF_HEADER, 0, &format!("x-key-{i}"), None);
        }
        assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Size);
    }

    #[test]
    fn outbound_answer_decodes_headers_query_grant_and_lifetime() {
        let mut w = Reply::new();
        w.put_pair(t::SET_HEADER, "authorization", b"Bearer t")
            .unwrap();
        w.put_pair(t::SET_QUERY, "key", b"v").unwrap();
        w.put(t::GRANT_UPDATE, b"grant").unwrap();
        put_fact(&mut w, abi::F_CACHE_S, 3600);
        w.put_metric(1, 1, 1.0, &[]).unwrap();
        let out = decode_outbound(recs(&w), false).unwrap();
        assert_eq!(out.headers.len(), 1);
        assert_eq!(&*out.headers[0].0, "authorization");
        assert_eq!(out.headers[0].1.as_slice(), b"Bearer t");
        assert_eq!(
            (&*out.query[0].0, out.query[0].1.as_slice()),
            ("key", &b"v"[..])
        );
        assert_eq!(out.grant_update.as_deref(), Some(&b"grant"[..]));
        assert_eq!(out.cache_s, 3600);

        // No F_CACHE_S = 0 (already expired); a lifetime past u32 is clamped.
        let mut w = Reply::new();
        w.put_pair(t::SET_HEADER, "x-goog-api-key", b"k").unwrap();
        assert_eq!(decode_outbound(recs(&w), false).unwrap().cache_s, 0);
        let mut w = Reply::new();
        put_fact(&mut w, abi::F_CACHE_S, u64::MAX);
        assert_eq!(decode_outbound(recs(&w), false).unwrap().cache_s, u32::MAX);

        // Another fact key, a second F_CACHE_S, a second GRANT_UPDATE or a login tag is a fault.
        let mut w = Reply::new();
        put_fact(&mut w, abi::F_EXPIRES_AT_S, 1);
        assert_eq!(decode_outbound(recs(&w), false).err(), Some(RecErr::Size));
        let mut w = Reply::new();
        put_fact(&mut w, abi::F_CACHE_S, 1);
        put_fact(&mut w, abi::F_CACHE_S, 2);
        assert_eq!(
            decode_outbound(recs(&w), false).err(),
            Some(RecErr::Unknown(tag::FACT))
        );
        let mut w = Reply::new();
        w.put(t::GRANT_UPDATE, b"a").unwrap();
        w.put(t::GRANT_UPDATE, b"b").unwrap();
        assert_eq!(
            decode_outbound(recs(&w), false).err(),
            Some(RecErr::Unknown(t::GRANT_UPDATE))
        );
        let mut w = Reply::new();
        w.put_text(t::REDIRECT, "https://idp").unwrap();
        assert_eq!(
            decode_outbound(recs(&w), false).err(),
            Some(RecErr::Unknown(t::REDIRECT))
        );
    }

    #[test]
    fn login_answers_follow_the_step() {
        let mut w = Reply::new();
        w.put_text(t::REDIRECT, "https://idp/authorize?state=k")
            .unwrap();
        w.put(t::STATE, b"st").unwrap();
        match decode_login(abi::LOGIN_BEGIN, false, recs(&w)).unwrap() {
            LoginAnswer::Redirect { url, state } => {
                assert_eq!(&*url, "https://idp/authorize?state=k");
                assert_eq!(state.as_slice(), b"st");
            }
            _ => panic!("not a redirect"),
        }
        // BEGIN without STATE, or STATE first, is malformed.
        let mut w = Reply::new();
        w.put_text(t::REDIRECT, "https://idp").unwrap();
        assert_eq!(
            decode_login(abi::LOGIN_BEGIN, false, recs(&w)).err(),
            Some(RecErr::Truncated)
        );
        let mut w = Reply::new();
        w.put(t::STATE, b"st").unwrap();
        assert_eq!(
            decode_login(abi::LOGIN_BEGIN, false, recs(&w)).err(),
            Some(RecErr::Unknown(t::STATE))
        );

        // COMPLETE of a caller connection answers GRANT; of a user login, an identity.
        let mut w = Reply::new();
        w.put(t::GRANT, b"opaque").unwrap();
        assert!(matches!(
            decode_login(abi::LOGIN_COMPLETE, true, recs(&w)),
            Ok(LoginAnswer::Grant(g)) if g.as_slice() == b"opaque"
        ));
        assert!(decode_login(abi::LOGIN_COMPLETE, false, recs(&w)).is_err());
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_text(tag::ID_GROUP, "eng").unwrap();
        match decode_login(abi::LOGIN_CREDENTIAL, false, recs(&w)).unwrap() {
            LoginAnswer::Identity(id) => {
                assert_eq!(id.subject(), "ada");
                assert_eq!(id.groups().collect::<Vec<_>>(), ["eng"]);
            }
            _ => panic!("not an identity"),
        }
        // A login identity carries no STRIP.
        w.put_text(t::STRIP, "authorization").unwrap();
        assert!(decode_login(abi::LOGIN_CREDENTIAL, false, recs(&w)).is_err());
    }

    #[test]
    fn refresh_answer_is_the_next_refresh_fact() {
        let w = Reply::new();
        assert_eq!(decode_refresh(recs(&w)).unwrap(), None);
        let mut w = Reply::new();
        put_fact(&mut w, abi::F_NEXT_REFRESH_S, 900);
        assert_eq!(decode_refresh(recs(&w)).unwrap(), Some(900));
        let mut w = Reply::new();
        put_fact(&mut w, abi::F_CACHE_S, 900);
        assert_eq!(decode_refresh(recs(&w)).unwrap_err(), RecErr::Size);
    }
}
