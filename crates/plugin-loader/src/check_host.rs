// SPDX-License-Identifier: Apache-2.0
//! Restricted host tables for config-only `check` calls; records any denied host-service attempt.
//!
//! Each running check holds a table of its own, told apart by its context word, so an attempt counts
//! against the check that lent the table whichever thread makes it (a plugin may spawn its own).
use busbar_plugin_sdk::ffi::{
    CryptoReq, CryptoRet, Ctx, DeploymentId, Host, HostFns, RawOut, Status, Str,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{PoisonError, RwLock};

struct Check {
    host: Host,
    attempted: AtomicBool,
}

/// Tables are `'static` to the plugin, so they are kept and lent again: as many as checks ever ran at once.
struct Checks {
    /// Indexed by context word less one.
    all: Vec<&'static Check>,
    idle: Vec<&'static Check>,
}

static CHECKS: RwLock<Checks> = RwLock::new(Checks {
    all: Vec::new(),
    idle: Vec::new(),
});

fn attempted(ctx: Ctx<'_>) {
    let checks = CHECKS.read().unwrap_or_else(PoisonError::into_inner);
    let check = ctx.word().checked_sub(1).and_then(|at| checks.all.get(at));
    if let Some(check) = check {
        check.attempted.store(true, Ordering::Release);
    }
}
extern "C" fn clock(ctx: Ctx<'_>) -> u64 {
    attempted(ctx);
    0
}
extern "C" fn random(ctx: Ctx<'_>, _: usize) -> CryptoRet<'_> {
    attempted(ctx);
    CryptoRet::empty(ctx, busbar_plugin_sdk::host::crypto_status::LIMIT)
}
extern "C" fn crypto<'e>(ctx: Ctx<'e>, _: &CryptoReq<'_>) -> CryptoRet<'e> {
    attempted(ctx);
    CryptoRet::empty(ctx, busbar_plugin_sdk::host::crypto_status::LIMIT)
}
extern "C" fn log(ctx: Ctx<'_>, _: u32, _: u32, _: Str<'_>) {
    attempted(ctx);
}
extern "C" fn level(ctx: Ctx<'_>) -> u32 {
    attempted(ctx);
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
    ctx: Ctx<'_>,
    _id: u64,
    _call: &busbar_plugin_sdk::ffi::vt::Call<'_>,
    _out: &mut RawOut,
) -> Status {
    attempted(ctx);
    Status::REFUSED
}

fn host(ctx: usize) -> Host {
    Host::new(
        ctx,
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
    )
}

fn lend() -> &'static Check {
    let mut checks = CHECKS.write().unwrap_or_else(PoisonError::into_inner);
    if let Some(check) = checks.idle.pop() {
        check.attempted.store(false, Ordering::Release);
        return check;
    }
    let check: &'static Check = Box::leak(Box::new(Check {
        host: host(checks.all.len() + 1),
        attempted: AtomicBool::new(false),
    }));
    checks.all.push(check);
    check
}

pub(super) fn run<T>(body: impl FnOnce(&'static Host) -> T) -> (T, bool) {
    let check = lend();
    let result = body(&check.host);
    let attempted = check.attempted.load(Ordering::Acquire);
    CHECKS
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .idle
        .push(check);
    (result, attempted)
}
