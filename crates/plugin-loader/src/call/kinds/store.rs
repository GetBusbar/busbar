// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Store kind ABI call wrappers.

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

    // Runs `clock` on an already-entered single-flight recovery probe, bypassing the open-breaker gate.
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

    pub fn info<'o>(&self, buf: &'o mut HostOut) -> Result<Answer<'o>, CallError> {
        pack::info(Mono::NONE.0, |call| {
            call::plain(&self.to, INFO, call, &[], buf)
        })
    }
}
