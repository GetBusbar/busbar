// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane: eleven methods. `request` and `probe` open a session; `upstream`, `piece`, `rewrite` and
//! `channel` run on one; `end` ends it; `render`, `demux` and `select_resources` are plain; `admin` is
//! async. Every call is the sdk's (`plane::pack`, `plane::slot`).

use busbar_plugin_sdk::fail::{CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::{Answer, OwnedAnswer};
use busbar_plugin_sdk::host_side::driver::Driver;
use busbar_plugin_sdk::host_side::entry::Pure;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::HostOut;
use busbar_plugin_sdk::plane::{pack, slot, PlaneReq, Target};
use busbar_plugin_sdk::records::RecErr;
use busbar_plugin_sdk::types::{Bytes, Str};

use crate::call::{self, Eager, Judge, Mono, Sess};

pub const REQUEST: u8 = slot::request as u8;
pub const UPSTREAM: u8 = slot::upstream as u8;
pub const PIECE: u8 = slot::piece as u8;
pub const END: u8 = slot::end as u8;
pub const REWRITE: u8 = slot::rewrite as u8;
pub const RENDER: u8 = slot::render as u8;
pub const ADMIN: u8 = slot::admin as u8;
pub const PROBE: u8 = slot::probe as u8;
pub const DEMUX: u8 = slot::demux as u8;
pub const SELECT_RESOURCES: u8 = slot::select_resources as u8;
pub const CHANNEL: u8 = slot::channel as u8;

super::proxy!(Plane);

/// One live plane session (a request or a probe).
pub type SessionHandle = Sess<busbar_plugin_sdk::ffi::kind::Plane>;

impl Proxy {
    /// Opens the request's session. `blobs[3]` = `body`.
    pub fn request<'o>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        req: &PlaneReq<'_>,
        body: &[u8],
    ) -> Result<(Option<SessionHandle>, Answer<'o>), CallError> {
        self.request_as(buf, at, req, body, Eager)
    }

    /// `request`, its envelope judged as `envelope` says (the plane adapter defers it to its one walk).
    pub fn request_as<'o, J: Judge>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        req: &PlaneReq<'_>,
        body: &[u8],
        envelope: J,
    ) -> Result<(Option<SessionHandle>, J::Out<'o>), CallError> {
        let headers = req.headers.get();
        pack::request(at.0, req, Bytes::new(body), |call| {
            call::opens_as(&self.to, REQUEST, call, headers, buf, envelope)
        })
    }

    /// `blobs[3]` = `arg`.
    pub fn render<'o>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        req: &PlaneReq<'_>,
        what: u32,
        arg: &[u8],
    ) -> Result<Answer<'o>, CallError> {
        self.render_as(buf, at, req, what, arg, Eager)
    }

    /// `render`, its envelope judged as `envelope` says.
    pub fn render_as<'o, J: Judge>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        req: &PlaneReq<'_>,
        what: u32,
        arg: &[u8],
        envelope: J,
    ) -> Result<J::Out<'o>, CallError> {
        let headers = req.headers.get();
        pack::render(at.0, req, what, Bytes::new(arg), |call| {
            call::plain_as(&self.to, RENDER, call, headers, buf, envelope)
        })
    }

    /// `blobs[0]` = `arg`.
    pub fn admin<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        arg: HostOut,
        op: u32,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(
            &self.to,
            drv,
            ADMIN,
            at,
            arg,
            true,
            move |mono, arg, cross| pack::admin(mono, op, arg, cross),
        )
    }

    /// Opens a probe's session, its envelope judged as `envelope` says.
    pub fn probe_as<'o, J: Judge>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        target: &Target<'_>,
        envelope: J,
    ) -> Result<(Option<SessionHandle>, J::Out<'o>), CallError> {
        let params = target.params.get();
        pack::probe(at.0, target, |call| {
            call::opens_as(&self.to, PROBE, call, params, buf, envelope)
        })
    }

    /// `blobs[3]` = `body`.
    pub fn select_resources<'o>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        mode: u32,
        req: &PlaneReq<'_>,
        body: &[u8],
    ) -> Result<Answer<'o>, CallError> {
        // Resource selection is pure: no host service authority, and a plugin that asks for one is
        // faulted even if it ignores the denial and answers.
        let pure = Pure::enter();
        let headers = req.headers.get();
        let answer = pack::select_resources(at.0, mode, req, Bytes::new(body), |call| {
            call::plain(&self.to, SELECT_RESOURCES, call, headers, buf)
        })?;
        if pure.violated() {
            return Err(self
                .instance()
                .charge(FaultReason::BadRecords(RecErr::Reserved)));
        }
        Ok(answer)
    }

    /// texts: key. blobs: message. The envelope is judged as `envelope` says.
    pub fn demux_as<'o, J: Judge>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        key: &str,
        message: &[u8],
        envelope: J,
    ) -> Result<J::Out<'o>, CallError> {
        pack::demux(at.0, Str::new(key), Bytes::new(message), |call| {
            call::plain_as(&self.to, DEMUX, call, &[], buf, envelope)
        })
    }
}

// The calls on a live plane session. Free functions: the session type is the ports crate's, so this
// crate cannot add methods to it.

pub fn upstream<'o>(
    s: &mut SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
    target: &Target<'_>,
) -> Result<Answer<'o>, CallError> {
    upstream_as(s, buf, at, target, Eager)
}

/// `upstream`, its envelope judged as `envelope` says.
pub fn upstream_as<'o, J: Judge>(
    s: &mut SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
    target: &Target<'_>,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    let params = target.params.get();
    pack::upstream(at.0, target, |call| {
        call::on_as(s, UPSTREAM, call, params, buf, envelope)
    })
}

pub fn channel<'o>(
    s: &mut SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
    target: &Target<'_>,
) -> Result<Answer<'o>, CallError> {
    // Selected-channel preparation is pure: no host service authority, and a plugin that asks for
    // one is faulted even if it ignores the denial and answers.
    let pure = Pure::enter();
    let params = target.params.get();
    let answer = pack::channel(at.0, target, |call| call::on(s, CHANNEL, call, params, buf))?;
    if pure.violated() {
        return Err(s.inst.charge(FaultReason::BadRecords(RecErr::Reserved)));
    }
    Ok(answer)
}

/// `blobs[0]` = `bytes`; the envelope is judged as `envelope` says.
#[allow(clippy::too_many_arguments)]
pub fn piece_as<'o, J: Judge>(
    s: &mut SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
    from: u32,
    exchange: u32,
    flags: u32,
    bytes: &[u8],
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    pack::piece(at.0, from, exchange, flags, Bytes::new(bytes), |call| {
        call::on_as(s, PIECE, call, &[], buf, envelope)
    })
}

/// `piece` on caller-owned fixed storage: one call, no shared buffer, no growth.
pub fn piece_fixed<'o>(
    s: &mut SessionHandle,
    buf: &'o mut [u8],
    at: Mono,
    from: u32,
    exchange: u32,
    flags: u32,
    bytes: &[u8],
) -> Result<(Answer<'o>, usize), CallError> {
    pack::piece(at.0, from, exchange, flags, Bytes::new(bytes), |call| {
        call::on_fixed(s, PIECE, call, &[], buf)
    })
}

/// Ends the session (the handle is spent whatever the answer); the envelope is judged as `envelope` says.
pub fn end_as<'o, J: Judge>(
    s: SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    pack::end(at.0, |call| call::ends_as(s, END, call, buf, envelope))
}

/// `blobs[0]` = `conversation`; the envelope is judged as `envelope` says.
pub fn rewrite_as<'o, J: Judge>(
    s: &mut SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
    conversation: &[u8],
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    pack::rewrite(at.0, Bytes::new(conversation), |call| {
        call::on_as(s, REWRITE, call, &[], buf, envelope)
    })
}
