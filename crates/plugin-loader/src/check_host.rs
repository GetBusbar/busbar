// SPDX-License-Identifier: Apache-2.0
//! Restricted host table for config-only `check` calls; records any denied host-service attempt.
use busbar_plugin_sdk::ffi::{
    CryptoReq, CryptoRet, Ctx, DeploymentId, Host, HostFns, RawOut, Status, Str,
};
use std::cell::Cell;

thread_local! { static ATTEMPTED: Cell<bool> = const { Cell::new(false) }; }
fn attempted() {
    ATTEMPTED.set(true);
}
extern "C" fn clock(_: Ctx<'_>) -> u64 {
    attempted();
    0
}
extern "C" fn random(ctx: Ctx<'_>, _: usize) -> CryptoRet<'_> {
    attempted();
    CryptoRet::empty(ctx, busbar_plugin_sdk::host::crypto_status::LIMIT)
}
extern "C" fn crypto<'e>(ctx: Ctx<'e>, _: &CryptoReq<'_>) -> CryptoRet<'e> {
    attempted();
    CryptoRet::empty(ctx, busbar_plugin_sdk::host::crypto_status::LIMIT)
}
extern "C" fn log(_: Ctx<'_>, _: u32, _: u32, _: Str<'_>) {
    attempted();
}
extern "C" fn level(_: Ctx<'_>) -> u32 {
    attempted();
    0
}
// Answer-buffer growth is pure host memory (bounded by max_out), not a host service.
extern "C" fn grow(_: Ctx<'_>, raw: &mut RawOut, need: usize) -> bool {
    busbar_plugin_sdk::host_side::host_vt::vt::grow(raw, need)
}
// Pure process-state read allowed during `check` so plugins can bind to the deployment ID.
extern "C" fn deployment(_: Ctx<'_>) -> DeploymentId {
    busbar_plugin_sdk::host_side::host_vt::vt::deployment()
}
extern "C" fn service(
    _: Ctx<'_>,
    _id: u64,
    _call: &busbar_plugin_sdk::ffi::vt::Call<'_>,
    _out: &mut RawOut,
) -> Status {
    attempted();
    Status::REFUSED
}
static CHECK_HOST: Host = Host::new(
    0,
    HostFns {
        now: Some(clock),
        mono: Some(clock),
        random: Some(random),
        crypto: Some(crypto),
        log: Some(log),
        log_level: Some(level),
        grow: Some(grow),
        deployment: Some(deployment),
        service: Some(service),
    },
);

pub(super) fn run<T>(body: impl FnOnce(&'static Host) -> T) -> (T, bool) {
    ATTEMPTED.set(false);
    let result = body(&CHECK_HOST);
    (result, ATTEMPTED.replace(false))
}
