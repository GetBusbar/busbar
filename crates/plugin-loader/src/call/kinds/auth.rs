// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Auth: `verify` (plain, the request view by position), and six async methods: `login`, `outbound`,
//! `refresh`, `serve`, `frame` and `verify_io` (D-AUTH-VERIFY-IO: the verifier that must do I/O, restored in
//! the next free slot so no other slot moves).

use busbar_plugin_abi::auth::AuthReq;
use busbar_plugin_abi::fail::CallError;
use busbar_plugin_abi::host_side::answer::{Answer, OwnedAnswer};
use busbar_plugin_abi::host_side::driver::Driver;
use busbar_plugin_abi::host_side::needs::Needs;
use busbar_plugin_abi::host_side::out_bufs::HostOut;
use zerocopy::{Immutable, IntoBytes};

use crate::call::frame::pairs;
use crate::call::{self, Frame, Mono};

pub const VERIFY: u8 = 0;

pub const LOGIN: u8 = 1;
pub const OUTBOUND: u8 = 2;
pub const REFRESH: u8 = 3;
pub const SERVE: u8 = 4;
/// 1.6 growth (A1): the optional per-message slot of a STYLE_FRAME style (M_FRAME).
pub const FRAME: u8 = 5;
/// D-AUTH-VERIFY-IO: the I/O verify (M_VERIFY_IO), appended after `frame`.
pub const VERIFY_IO: u8 = 6;

/// The head of `verify`: `flags:u32, _r:u32, now_s:u64`.
#[repr(C)]
#[derive(Clone, Copy, IntoBytes, Immutable)]
pub struct VerifyHead {
    pub flags: u32,
    pub _r: u32,
    pub now_s: u64,
}

/// The head of `login`.
#[repr(C)]
#[derive(Clone, Copy, IntoBytes, Immutable)]
pub struct LoginHead {
    pub step: u32,
}

/// `verify`'s call: texts method, path, query, authority, peer; blobs headers (a pair list),
/// tls_peer_cert, body, issued. Every field is lent from where the request already lies.
pub(crate) fn verify_frame<'a>(req: &AuthReq<'a>) -> Frame<'a, VerifyHead, 5, 4> {
    Frame::raw(
        VerifyHead {
            flags: req.flags,
            _r: 0,
            now_s: req.now_s,
        },
        [req.method, req.path, req.query, req.authority, req.peer],
        [
            pairs(req.headers.get()),
            req.tls_peer_cert,
            req.body,
            req.issued,
        ],
    )
}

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
        let frame = verify_frame(req);
        call::plain(&self.to, VERIFY, at, &frame, headers, buf)
    }

    /// `blobs[0]` = `input`.
    pub fn login<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        input: HostOut,
        step: u32,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, LOGIN, at, LoginHead { step }, input, true)
    }

    /// `blobs[0]` = `req`.
    pub fn outbound<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        req: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, OUTBOUND, at, (), req, true)
    }

    /// No bytes: `work` is only the chain's working block.
    pub fn refresh<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        work: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, REFRESH, at, (), work, false)
    }

    /// `blobs[0]` = `req`.
    pub fn serve<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        req: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, SERVE, at, (), req, true)
    }

    /// `blobs[0]` = `req` (FR_HEAD, FR_CHAIN, FR_PAYLOAD, FACT(F_NOW_S)).
    pub fn frame<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        req: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, FRAME, at, (), req, true)
    }

    /// `blobs[0]` = `req` (the Q_* request records, PAIR* headers, FACT(F_NOW_S)).
    pub fn verify_io<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        req: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, VERIFY_IO, at, (), req, true)
    }
}
