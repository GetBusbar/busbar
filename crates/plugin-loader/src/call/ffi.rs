// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Single FFI boundary adapter between `call` and `busbar-plugin-sdk` host entry points.

use std::sync::Arc;

use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::answer::OwnedAnswer;
use busbar_plugin_sdk::host_side::driver::{Driver, First, Instance};
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::HostOut;
use busbar_plugin_sdk::types::Status;

pub use busbar_plugin_sdk::ffi::host::{ChainBufs, OutLease};
pub use busbar_plugin_sdk::ffi::vt::Call;
pub use busbar_plugin_sdk::ffi::Kind;

/// Live plugin instance handle for kind `K`.
pub type Live<K> = busbar_plugin_sdk::ffi::host::Instance<K>;
/// Live plugin session handle for kind `K`; cancels automatically on drop.
pub type LiveSession<K> = busbar_plugin_sdk::ffi::host::Session<K>;

pub(crate) fn live<K: Kind>(inst: &Instance) -> Option<Arc<Live<K>>> {
    inst.live::<K>()
}

#[inline(always)]
pub(crate) fn plain<K: Kind>(
    live: &Live<K>,
    method: u8,
    call: &Call<'_>,
    lease: &mut OutLease<'_>,
) -> Status {
    live.call(usize::from(method), call, lease)
}

#[inline(always)]
pub(crate) fn opens<K: Kind>(
    live: &Arc<Live<K>>,
    method: u8,
    call: &Call<'_>,
    lease: &mut OutLease<'_>,
) -> (Status, Option<LiveSession<K>>) {
    live.open_session(usize::from(method), call, lease)
}

#[inline(always)]
pub(crate) fn on<K: Kind>(
    session: &mut LiveSession<K>,
    method: u8,
    call: &Call<'_>,
    lease: &mut OutLease<'_>,
) -> Status {
    session.call(usize::from(method), call, lease)
}

#[inline(always)]
pub(crate) fn ends<K: Kind>(
    session: LiveSession<K>,
    method: u8,
    call: &Call<'_>,
    lease: &mut OutLease<'_>,
) -> Status {
    session.end(usize::from(method), call, lease)
}

#[inline(always)]
pub(crate) fn token<K: Kind>(session: &LiveSession<K>) -> u64 {
    session.token()
}

pub(crate) fn starts<'i, K: Kind>(
    live: &'i Live<K>,
    method: u8,
    bufs: ChainBufs,
    pack: impl FnOnce(&ChainBufs, &mut dyn FnMut(&Call<'_>) -> Status) -> Status,
    lease: &mut OutLease<'_>,
) -> First<'i, K> {
    live.start(usize::from(method), bufs, pack, lease).into()
}

#[inline(always)]
pub(crate) fn staged(req: &mut HostOut) -> (ChainBufs, usize) {
    busbar_plugin_sdk::host_side::proxy::staged(req)
}

pub(crate) async fn run<'a, 'i, K, N, F>(
    drv: &'a mut Driver<'a, N>,
    entry: u8,
    max_out: usize,
    req: HostOut,
    start: F,
) -> Result<OwnedAnswer, CallError>
where
    K: Kind,
    N: Needs,
    F: FnOnce(&mut HostOut, &mut OutLease) -> First<'i, K> + Send,
{
    drv.run::<K, F>(entry, max_out, req, start)
        .await
        .map(|finished| finished.answer)
}

// Returns `None` when the FFI nesting bound is exceeded (host fault, not a plugin fault).
#[inline(always)]
pub(crate) fn guard<R>(
    slot: u32,
    entry: u8,
    out: &mut HostOut,
    call: impl FnOnce(&mut OutLease) -> R,
) -> Option<R> {
    busbar_plugin_sdk::host_side::entry::guard(slot, entry, out, call)
}

#[inline(always)]
pub(crate) fn guard_fixed<R>(
    slot: u32,
    entry: u8,
    out: &mut [u8],
    call: impl for<'loan> FnOnce(&mut OutLease<'loan>) -> R,
) -> Option<R> {
    busbar_plugin_sdk::host_side::entry::guard_fixed(slot, entry, out, call)
}
