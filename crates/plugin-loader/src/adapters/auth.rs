// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth adapter: `AuthPort` over the auth kind's `Proxy` (IF §11.3, §8.3).
//!
//! Each verify invocation makes exactly one plugin call. Sync verification returns inline; verify_io
//! (D-AUTH-VERIFY-IO) encodes its request before it awaits the plugin. The kernel owns lookup, refresh and
//! replay.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use busbar_plugin_sdk::auth::{self as abi, AuthReq};
use busbar_plugin_sdk::fail::{fact, failed, refused, CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::host_side::driver::{Driver, Instance};
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::{sync_out, BufQueues, HostOut};
use busbar_plugin_sdk::host_side::scrub::{fail_text, Scrub};
#[cfg(test)]
use busbar_plugin_sdk::records::Reply;
use busbar_plugin_sdk::records::{Full, RecErr, Records, Writer};
use busbar_plugin_sdk::types::Status;

use crate::call::kinds::auth::Proxy;
use crate::call::Mono;
use crate::instance::ErrorBook;
use busbar_plugin_sdk::host_side::codec::auth as codec;
#[cfg(test)]
use busbar_ports::auth::decode_login_identity;
use busbar_ports::auth::{
    decode_respond_ok, decode_verify_ok, AuthIn, AuthPort, FrameIn, FrameOut, Identity,
    LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut, UpstreamIn, Verify, VerifyAnswer,
    VerifyOk,
};
use busbar_ports::codec::auth as enc;
use busbar_ports::PluginCode;
use busbar_ports::{CallCx, PortError};

/// The auth port over one instance's proxy.
pub struct AuthAdapter<N: Needs> {
    proxy: Proxy,
    metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    /// SDK rc.2: the instance's ledger door (its D_LEDGER things); `None` = it declared none.
    ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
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
            ledger: None,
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

    pub(crate) fn ledgering(
        mut self,
        ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
    ) -> Self {
        self.ledger = ledger;
        self
    }

    fn sinks(&self, key: busbar_ports::ledger::LedgerKey) -> super::Sinks<'_> {
        super::Sinks {
            metrics: self.metrics.as_deref(),
            ledger: self.ledger.as_deref(),
            key,
        }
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
        key: busbar_ports::ledger::LedgerKey,
    ) -> Result<VerifyAnswer, PortError> {
        self.said_bit(a, busbar_contract::route::method_bit(method), key)
    }

    /// [`Self::said`] over the head method's route bit, which a verify_io chain reads before it awaits (no
    /// request view is held across the await).
    fn said_bit(
        &self,
        a: Result<Answer<'_>, CallError>,
        method_bit: u32,
        key: busbar_ports::ledger::LedgerKey,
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
            return super::accepted(&a, self.sinks(key), value);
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
        key: busbar_ports::ledger::LedgerKey,
    ) -> Result<VerifyAnswer, PortError> {
        sync_out(self.inst().max_out, |out| {
            self.said(self.proxy.verify(out, at, req), method, key)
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
        self.said_bit(Ok(owned.answer()), method_bit, cx.ledger)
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
                &codec::auth_req(req, issued.unwrap_or_default(), flags),
                req.method,
                cx.ledger,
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
            super::accepted(&a, self.sinks(cx.ledger), value)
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
            super::accepted(&a, self.sinks(cx.ledger), value)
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
            super::accepted(&a, self.sinks(cx.ledger), value)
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
            super::accepted(&a, self.sinks(cx.ledger), value)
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
            super::accepted(&a, self.sinks(cx.ledger), value)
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

// The auth kind's describe and answer readers are the sdk's (`busbar_plugin_sdk::host_side::codec::auth`);
// these are the names the loader and its callers have always used.
pub use busbar_plugin_sdk::host_side::codec::auth::{
    decode_body_max, decode_carrier, decode_carriers, decode_challenge, decode_outbound,
    decode_refresh, refuse_retired,
};

/// D_RESPONDER? (1.6 growth, A4): the sdk reader, told which method bits core's route vocabulary knows
/// (`METHOD_ANY`).
pub fn decode_responder(describe: Records<'_>) -> Result<Option<u32>, RecErr> {
    codec::decode_responder(describe, busbar_contract::route::METHOD_ANY)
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

/// A login OK answer for `step` (§8.3): the sdk reader's answer in core's types.
pub fn decode_login(step: u32, connect: bool, records: Records<'_>) -> Result<LoginAnswer, RecErr> {
    Ok(match codec::decode_login(step, connect, records)? {
        codec::LoginRead::Redirect { url, state } => LoginAnswer::Redirect { url, state },
        codec::LoginRead::Identity(id) => LoginAnswer::Identity(Identity::from(id)),
        codec::LoginRead::Grant(grant) => LoginAnswer::Grant(grant),
    })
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
    use busbar_plugin_sdk::auth::tag as t;
    use busbar_plugin_sdk::records::tag;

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

    fn auth_in<'a>(headers: &'a [busbar_plugin_sdk::types::Pair<'a>]) -> AuthIn<'a> {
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
        use busbar_plugin_sdk::records::MaskRec;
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
}
