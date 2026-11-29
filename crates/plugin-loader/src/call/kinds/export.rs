// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Export: `deliver` (async), `render` (plain), `confirm` (async, no bytes). Every call is the sdk's
//! (`export::pack`, `export::slot`).

use busbar_plugin_sdk::export::{pack, slot};
use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::answer::{Answer, OwnedAnswer};
use busbar_plugin_sdk::host_side::driver::Driver;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::HostOut;
use busbar_plugin_sdk::types::Bytes;

use crate::call::{self, Mono};

pub const DELIVER: u8 = slot::deliver as u8;
pub const RENDER: u8 = slot::render as u8;
pub const CONFIRM: u8 = slot::confirm as u8;

super::proxy!(Export);

impl Proxy {
    /// `blobs[0]` = `batch`; `lines` is the count of lines in it.
    #[allow(clippy::too_many_arguments)]
    pub fn deliver<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        batch: HostOut,
        stream: u32,
        delivery: u64,
        attempt: u32,
        lines: u32,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(
            &self.to,
            drv,
            DELIVER,
            at,
            batch,
            true,
            move |mono, batch, cross| {
                pack::deliver(mono, stream, delivery, attempt, lines, batch, cross)
            },
        )
    }

    pub fn render<'o>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        scope: u32,
        snapshot: &[u8],
    ) -> Result<Answer<'o>, CallError> {
        pack::render(at.0, scope, Bytes::new(snapshot), |call| {
            call::plain(&self.to, RENDER, call, &[], buf)
        })
    }

    /// No bytes: `work` is only the chain's working block.
    pub fn confirm<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        work: HostOut,
        delivery: u64,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(
            &self.to,
            drv,
            CONFIRM,
            at,
            work,
            false,
            move |mono, _, cross| pack::confirm(mono, delivery, cross),
        )
    }
}
