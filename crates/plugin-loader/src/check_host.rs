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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ignored_synchronous_host_results_still_refuse_config_only_check() {
        let (_, attempted) = run(|host| {
            host.scoped(|ctx| {
                host.fns().now.expect("denial entry")(ctx);
            })
        });
        assert!(attempted);
        assert!(
            !run(|_| ()).1,
            "a fresh pure parser does not inherit another check's attempt"
        );
    }

    #[test]
    fn a_grow_is_not_an_attempt() {
        let (grown, attempted) = run(|host| {
            let mut block = [0u8; 8];
            let mut raw = RawOut::over(&mut block);
            host.scoped(|ctx| host.fns().grow.expect("grow entry")(ctx, &mut raw, 64))
        });
        assert!(!grown, "no ACTIVE block outside an entry");
        assert!(
            !attempted,
            "a grow is the host's buffer, not a host service"
        );
    }

    #[test]
    fn a_check_cannot_mac_over_parts_and_the_attempt_is_remembered() {
        use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};
        let (mac, attempted) = run(|host| {
            let mut digest = Digest::empty();
            host.hmac_parts_into(Hash::Sha256, &[0x0b; 20], &[b"id", b"body"], &mut digest)
                .map(|()| digest.as_slice().to_vec())
        });
        assert_eq!(mac, Err(CryptoErr::Rng));
        assert!(attempted);
    }

    #[test]
    fn a_deployment_read_is_not_an_attempt_but_every_other_service_still_is() {
        let (_, attempted) = run(|host| {
            host.scoped(|ctx| {
                host.fns().deployment.expect("deployment entry")(ctx);
            })
        });
        assert!(!attempted, "check binds to the install with deployment_id");
        let (_, attempted) = run(|host| {
            host.scoped(|ctx| {
                host.fns().deployment.expect("deployment entry")(ctx);
                host.fns().log_level.expect("denial entry")(ctx);
            })
        });
        assert!(
            attempted,
            "a deployment read does not lift the denial of another host service"
        );
    }
}
