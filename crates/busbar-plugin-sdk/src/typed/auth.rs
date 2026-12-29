// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE AUTH KIND, typed: check a credential (`verify`, or `verify_io` when the check needs host I/O), log a user in,
//! produce an upstream credential (`outbound`, `frame`), refresh keys, serve provisioning. Core owns sessions,
//! caching, attribution and policy. Fail-closed by construction: the only admitting answer is `allow(subject)` with
//! a non-empty subject, finished into the `Answer` a verify or login must return; every `Err`, panic or refusal
//! denies, and whatever a failing call wrote is discarded.

use super::{Ctx, Fail, Plugin};

/// A credential checker or producer. Each method answers into its sink; the defaults are "not offered".
pub trait Auth: Plugin {
    /// The methods core may call (`Methods::VERIFY.and(Methods::LOGIN)`); `Methods::NONE` = core's default.
    const METHODS: Methods;
    /// What core must know about this image (`Facts::NEEDS_BODY`, `Facts::LOGIN_REDIRECT`, ...).
    const FACTS: Facts = Facts::NONE;

    /// Hot, pure compute: judge one request head in place. Deny with `Err(Deny::NotMine.into())` and the like.
    fn verify<'w>(
        &self,
        cx: Ctx<'_>,
        req: &Request<'_>,
        v: Verdict<'w, Now<'_>>,
    ) -> Result<Answer<'w>, Fail> {
        let _ = (cx, req, v);
        Err(Fail::unsupported())
    }
    /// The same verdict when the check needs host I/O; `req.read(|r| ..)` reads the request in place.
    fn verify_io<'w>(
        &self,
        cx: Ctx<'static>,
        req: Input<Request<'_>>,
        v: Verdict<'w, Later>,
    ) -> impl Future<Output = Result<Answer<'w>, Fail>> + Send {
        let _ = (cx, req, v);
        async { Err(Fail::unsupported()) }
    }
    fn login<'w>(
        &self,
        cx: Ctx<'static>,
        step: Step,
        input: Input<LoginIn<'_>>,
        out: Login<'w, Later>,
    ) -> impl Future<Output = Result<Answer<'w>, Fail>> + Send {
        let _ = (cx, step, input, out);
        async { Err(Fail::unsupported()) }
    }
    fn outbound(
        &self,
        cx: Ctx<'static>,
        req: Input<OutboundIn<'_>>,
        out: &mut Outbound<'_>,
    ) -> impl Future<Output = Result<(), Fail>> + Send {
        let _ = (cx, req, out);
        async { Err(Fail::unsupported()) }
    }
    fn frame(
        &self,
        cx: Ctx<'static>,
        req: Input<FrameIn<'_>>,
        out: &mut Framed<'_>,
    ) -> impl Future<Output = Result<(), Fail>> + Send {
        let _ = (cx, req, out);
        async { Err(Fail::unsupported()) }
    }
    fn serve(
        &self,
        cx: Ctx<'static>,
        req: Input<ServeIn<'_>>,
        out: &mut Served<'_>,
    ) -> impl Future<Output = Result<(), Fail>> + Send {
        let _ = (cx, req, out);
        async { Err(Fail::unsupported()) }
    }
    /// Cold: re-fetch keys or metadata, and say when to refresh next.
    fn refresh(
        &self,
        cx: Ctx<'static>,
        out: &mut Refreshed<'_>,
    ) -> impl Future<Output = Result<(), Fail>> + Send {
        let _ = (cx, out);
        async { Err(Fail::unsupported()) }
    }
    /// Post-response settlement callback (`Facts::SETTLE`, dispatched over `M_VERIFY_IO`).
    fn settle(
        &self,
        cx: Ctx<'static>,
        req: Input<SettleIn<'_>>,
        out: Settled<'_>,
    ) -> impl Future<Output = Result<(), Fail>> + Send {
        let _ = (cx, req, out);
        async { Err(Fail::unsupported()) }
    }
    /// The browser-redirect authorization endpoint `open` discovered, stated once after the instance opens.
    fn authorization_endpoint(&self) -> Option<&str> {
        None
    }
}

pub use super::auth_adapter::{
    Answer, Challenge, Deny, DescribeAuth, Facts, FrameIn, FrameRecord, Framed, Header, Identity,
    Input, Later, Login, LoginIn, LoginRecord, Methods, Now, Outbound, OutboundIn, OutboundRecord,
    Refreshed, Request, Responder, ServeIn, Served, SettleIn, Settled, Sink, Step, Style, Verdict,
};
/// The DIRECTORY host I/O (`cx.need(Dir::..)`) of a provisioning image.
pub use crate::need::api::{Dir, DirOut};
