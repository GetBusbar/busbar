// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook: `on` (plain) and `on_io` (async); head `point`, `blobs[0]` = the view. Every call is the sdk's
//! (`hook::pack`, `hook::slot`).

use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::hook::{pack, slot};
use busbar_plugin_sdk::host_side::answer::{Answer, OwnedAnswer};
use busbar_plugin_sdk::host_side::driver::Driver;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::HostOut;
use busbar_plugin_sdk::types::Bytes;

use crate::call::{self, Mono};

pub const ON: u8 = slot::on as u8;
pub const ON_IO: u8 = slot::on_io as u8;

super::proxy!(Hook);

impl Proxy {
    pub fn on<'o>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        point: u32,
        view: &[u8],
    ) -> Result<Answer<'o>, CallError> {
        pack::on(at.0, point, Bytes::new(view), |call| {
            call::plain(&self.to, ON, call, &[], buf)
        })
    }

    /// `blobs[0]` = `view`.
    pub fn on_io<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        view: HostOut,
        point: u32,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(
            &self.to,
            drv,
            ON_IO,
            at,
            view,
            true,
            move |mono, view, cross| pack::on_io(mono, point, view, cross),
        )
    }
}
