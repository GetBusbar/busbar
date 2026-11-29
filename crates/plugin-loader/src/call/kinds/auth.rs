// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Auth: `verify` (plain, the request view by position), and six async methods: `login`, `outbound`,
//! `refresh`, `serve`, `frame` and `verify_io` (D-AUTH-VERIFY-IO: the verifier that must do I/O, restored in
//! the next free slot so no other slot moves). Every call is the sdk's (`auth::pack`, `auth::slot`).

use busbar_plugin_sdk::auth::{pack, slot, AuthReq};
use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::answer::{Answer, OwnedAnswer};
use busbar_plugin_sdk::host_side::driver::Driver;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::HostOut;

use crate::call::{self, Mono};

pub const VERIFY: u8 = slot::verify as u8;
pub const LOGIN: u8 = slot::login as u8;
pub const OUTBOUND: u8 = slot::outbound as u8;
pub const REFRESH: u8 = slot::refresh as u8;
pub const SERVE: u8 = slot::serve as u8;
/// 1.6 growth (A1): the optional per-message slot of a STYLE_FRAME style (M_FRAME).
pub const FRAME: u8 = slot::frame as u8;
/// D-AUTH-VERIFY-IO: the I/O verify (M_VERIFY_IO), appended after `frame`.
pub const VERIFY_IO: u8 = slot::verify_io as u8;

super::proxy!(Auth);

impl Proxy {
    /// texts: method, path, query, authority, peer. blobs: headers (a pair list), tls_peer_cert, body,
    /// issued. Every field is lent from where the request already lies.
    pub fn verify<'o>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        req: &AuthReq<'_>,
    ) -> Result<Answer<'o>, CallError> {
        let headers = req.headers.get();
        pack::verify(at.0, req, |call| {
            call::plain(&self.to, VERIFY, call, headers, buf)
        })
    }

    /// `blobs[0]` = `input`.
    pub fn login<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        input: HostOut,
        step: u32,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(
            &self.to,
            drv,
            LOGIN,
            at,
            input,
            true,
            move |mono, input, cross| pack::login(mono, step, input, cross),
        )
    }

    /// `blobs[0]` = `req`.
    pub fn outbound<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        req: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(
            &self.to,
            drv,
            OUTBOUND,
            at,
            req,
            true,
            |mono, req, cross| pack::outbound(mono, req, cross),
        )
    }

    /// No bytes: `work` is only the chain's working block.
    pub fn refresh<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        work: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, REFRESH, at, work, false, |mono, _, cross| {
            pack::refresh(mono, cross)
        })
    }

    /// `blobs[0]` = `req`.
    pub fn serve<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        req: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, SERVE, at, req, true, |mono, req, cross| {
            pack::serve(mono, req, cross)
        })
    }

    /// `blobs[0]` = `req` (FR_HEAD, FR_CHAIN, FR_PAYLOAD, FACT(F_NOW_S)).
    pub fn frame<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        req: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, FRAME, at, req, true, |mono, req, cross| {
            pack::frame(mono, req, cross)
        })
    }

    /// `blobs[0]` = `req` (the Q_* request records, PAIR* headers, FACT(F_NOW_S)).
    pub fn verify_io<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        req: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(
            &self.to,
            drv,
            VERIFY_IO,
            at,
            req,
            true,
            |mono, req, cross| pack::verify_io(mono, req, cross),
        )
    }
}
