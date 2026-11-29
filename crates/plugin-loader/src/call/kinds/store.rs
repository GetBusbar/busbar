// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Store: `read`, `scan`, `commit`, `clock` (async, one blob each) and `info` (plain, no arguments). Every
//! call is the sdk's (`store::pack`, `store::slot`).

use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::answer::{Answer, OwnedAnswer};
use busbar_plugin_sdk::host_side::driver::Driver;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::HostOut;
use busbar_plugin_sdk::store::{pack, slot};

use crate::call::{self, Mono};

pub const READ: u8 = slot::read as u8;
pub const SCAN: u8 = slot::scan as u8;
pub const COMMIT: u8 = slot::commit as u8;
pub const CLOCK: u8 = slot::clock as u8;
pub const INFO: u8 = slot::info as u8;

super::proxy!(Store);

impl Proxy {
    /// `blobs[0]` = `req`.
    pub fn read<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        req: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, READ, at, req, true, |mono, req, cross| {
            pack::read(mono, req, cross)
        })
    }

    /// `blobs[0]` = `req`.
    pub fn scan<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        req: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(&self.to, drv, SCAN, at, req, true, |mono, req, cross| {
            pack::scan(mono, req, cross)
        })
    }

    /// `blobs[0]` = `cand`.
    pub fn commit<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        cand: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(
            &self.to,
            drv,
            COMMIT,
            at,
            cand,
            true,
            |mono, cand, cross| pack::commit(mono, cand, cross),
        )
    }

    /// `blobs[0]` = `dataset`.
    pub fn clock<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        dataset: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(
            &self.to,
            drv,
            CLOCK,
            at,
            dataset,
            true,
            |mono, dataset, cross| pack::clock(mono, dataset, cross),
        )
    }

    /// `clock` as the store's background recovery probe (PLUGIN-FAULT-POLICY v3): the caller (the core
    /// flusher's tick) already holds the open instance's single-flight probe, so the call passes the gate that
    /// refuses every request while the instance is open.
    pub(crate) fn clock_probe<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        dataset: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain_entered(
            &self.to,
            drv,
            CLOCK,
            Mono::NONE,
            dataset,
            true,
            |mono, dataset, cross| pack::clock(mono, dataset, cross),
        )
    }

    /// No arguments.
    pub fn info<'o>(&self, buf: &'o mut HostOut) -> Result<Answer<'o>, CallError> {
        pack::info(Mono::NONE.0, |call| {
            call::plain(&self.to, INFO, call, &[], buf)
        })
    }
}
