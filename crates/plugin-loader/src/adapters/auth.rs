// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Auth adapter implementing `AuthPort` over a native auth plugin `Proxy`.
//!
//! Each verification performs a single plugin call; lookup, refresh, and replay remain in the kernel.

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
use busbar_plugin_sdk::records::{Full, RecErr, Records, Writer};
use busbar_plugin_sdk::types::Status;

use crate::call::kinds::auth::Proxy;
use crate::call::Mono;
use crate::instance::ErrorBook;
use busbar_plugin_sdk::host_side::codec::auth as codec;
use busbar_ports::auth::{
    decode_respond_ok, decode_verify_ok, AuthIn, AuthPort, FrameIn, FrameOut, Identity,
    LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut, UpstreamIn, Verify, VerifyAnswer,
    VerifyOk,
};
use busbar_ports::codec::auth as enc;
use busbar_ports::PluginCode;
use busbar_ports::{CallCx, PortError};

/// [`AuthPort`] implementation over a native auth plugin proxy.
pub struct AuthAdapter<N: Needs> {
    proxy: Proxy,
    metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
    needs: Arc<N>,
    cred_headers: Box<[Box<str>]>,
    issued_kind: Option<Box<str>>,
    body_max: Option<u64>,
    challenge: Option<Box<str>>,
    carriers: Box<[busbar_ports::auth::DeclaredCarrier]>,
    responder: Option<u32>,
    errors: &'static ErrorBook,
    undeclared: AtomicBool,
}

impl<N: Needs> AuthAdapter<N> {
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

    fn said(
        &self,
        a: Result<Answer<'_>, CallError>,
        method: &str,
        key: busbar_ports::ledger::LedgerKey,
    ) -> Result<VerifyAnswer, PortError> {
        self.said_bit(a, busbar_contract::route::method_bit(method), key)
    }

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

trait Encode {
    fn encode<W: Writer>(&self, w: &mut W) -> Result<(), Full>;
}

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

struct Nothing;
impl Encode for Nothing {
    fn encode<W: Writer>(&self, _: &mut W) -> Result<(), Full> {
        Ok(())
    }
}

fn chain_req(max_out: usize, e: &impl Encode) -> Result<HostOut, PortError> {
    let mut req = BufQueues::global().acquire(max_out);
    e.encode(&mut req).map_err(|_| over_max_out())?;
    Ok(req)
}

pub use busbar_plugin_sdk::host_side::codec::auth::{
    decode_body_max, decode_carrier, decode_carriers, decode_challenge, decode_outbound,
    decode_refresh, refuse_retired,
};

/// Decode `D_RESPONDER` against core's known route method bits.
pub fn decode_responder(describe: Records<'_>) -> Result<Option<u32>, RecErr> {
    codec::decode_responder(describe, busbar_contract::route::METHOD_ANY)
}

/// Deduplicated header field names across all header `D_CARRIER` entries (including proof carriers).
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

/// Decode a login OK answer for `step`.
pub fn decode_login(step: u32, connect: bool, records: Records<'_>) -> Result<LoginAnswer, RecErr> {
    Ok(match codec::decode_login(step, connect, records)? {
        codec::LoginRead::Redirect { url, state } => LoginAnswer::Redirect { url, state },
        codec::LoginRead::Identity(id) => LoginAnswer::Identity(Identity::from(id)),
        codec::LoginRead::Grant(grant) => LoginAnswer::Grant(grant),
    })
}

fn fault(e: RecErr) -> PortError {
    PortError::Call(CallError::Fault(match e {
        RecErr::Unknown(tag) => FaultReason::UnknownTag(tag),
        other => FaultReason::BadRecords(other),
    }))
}

fn over_max_out() -> PortError {
    PortError::Failed {
        code: failed::F_LIMIT,
        text: Box::from("the request exceeds the instance's max_out"),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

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

/// Build `VerifyAnswer::Refused` with plugin text scrubbed and truncated.
pub fn rejected(code: u32, text: &str, scrub: &Scrub) -> VerifyAnswer {
    VerifyAnswer::Refused {
        code,
        text: Box::from(&*fail_text(scrub, text)),
    }
}

/// Translate a `REFUSED` or `FAILED` auth answer into a scrubbed [`PortError`].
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
