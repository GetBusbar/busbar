// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Secret: `resolve` (async, one blob). The call is the sdk's (`secret::pack`, `secret::slot`).

use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::answer::OwnedAnswer;
use busbar_plugin_sdk::host_side::driver::Driver;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::HostOut;
use busbar_plugin_sdk::secret::{pack, slot};

use crate::call::{self, Mono};

pub const RESOLVE: u8 = slot::resolve as u8;

super::proxy!(Secret);

impl Proxy {
    /// `blobs[0]` = `reference`.
    pub fn resolve<'a, N: Needs>(
        &'a self,
        drv: &'a mut Driver<'a, N>,
        at: Mono,
        reference: HostOut,
    ) -> impl std::future::Future<Output = Result<OwnedAnswer, CallError>> + Send + 'a {
        call::chain(
            &self.to,
            drv,
            RESOLVE,
            at,
            reference,
            true,
            |mono, reference, cross| pack::resolve(mono, reference, cross),
        )
    }
}
