// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`StoreReplay`]: replay claims, one atomic put-if-absent in the core sub-namespace
//! (who.plugin, who.name, "replay"), visible to every replica (IF §12.11).

use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};

use crate::plane_grants::{core_caller, core_name, ReplayGuard};
use crate::plugin_records::{PluginRecords, RecordsDenied, Scope};

const TAG: &str = "replay";
/// The ttl bounds of a claim, seconds.
pub(crate) const MIN_TTL_S: u64 = 1;
pub const MAX_TTL_S: u64 = 86_400;

/// Replay claims over the plugin-records store `R`.
pub struct StoreReplay<R> {
    records: R,
}

impl<R: PluginRecords> StoreReplay<R> {
    pub fn new(records: R) -> Self {
        Self { records }
    }
}

impl<R: PluginRecords> ReplayGuard for StoreReplay<R> {
    fn claim_until<'a>(
        &'a self,
        who: &'a Caller<'_>,
        key: &'a [u8],
        expires_at_s: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        Box::pin(async move {
            let name = core_name(who.name, TAG);
            let ns = core_caller(who, &name);
            self.records
                .claim_until(&ns, Scope::default(), key, b"1", expires_at_s)
                .await
        })
    }
    fn claim<'a>(
        &'a self,
        who: &'a Caller<'_>,
        key: &'a [u8],
        ttl_s: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        Box::pin(async move {
            let name = core_name(who.name, TAG);
            let ns = core_caller(who, &name);
            self.records
                .claim(
                    &ns,
                    Scope::default(),
                    key,
                    b"1",
                    ttl_s.clamp(MIN_TTL_S, MAX_TTL_S),
                )
                .await
        })
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod limit_bounds {
    use super::*;
    use crate::plugin_records::StoreRecords;
    use busbar_plugin_sdk::host_side::caller::{CallStack, InstanceLimits};
    use busbar_plugin_sdk::types::KindCode;
    use std::sync::atomic::{AtomicU64, Ordering};

    const START: u64 = 1_800_000_000;
    static MIN_NOW: AtomicU64 = AtomicU64::new(START);
    static MAX_NOW: AtomicU64 = AtomicU64::new(START);

    fn min_clock() -> u64 {
        MIN_NOW.load(Ordering::SeqCst)
    }

    fn max_clock() -> u64 {
        MAX_NOW.load(Ordering::SeqCst)
    }

    fn caller(name: &str) -> Caller<'_> {
        Caller {
            plugin: "plane-x",
            kind: KindCode::Plane,
            name,
            instance: 7,
            slot: 0,
            chain: 1,
            deadline: std::time::Instant::now(),
            stack: CallStack::default(),
            out_of_process: false,
            mono_ns: 0,
            limits: InstanceLimits::default(),
        }
    }

    #[tokio::test]
    async fn min_ttl_s_holds_at_its_boundary() {
        assert_eq!(MIN_TTL_S, 1);
        let guard = StoreReplay::new(StoreRecords::with_clock(
            crate::real_store::core().await,
            min_clock,
        ));
        let who = caller("min-ttl");
        // A ttl of 0 is lifted to 1 s (never "no expiry"): the claim holds the clock's second...
        assert_eq!(guard.claim(&who, b"k", 0).await, Ok(true));
        assert_eq!(guard.claim(&who, b"k", 0).await, Ok(false));
        // ...and is due at exactly 1 s.
        MIN_NOW.store(START + MIN_TTL_S, Ordering::SeqCst);
        assert_eq!(guard.claim(&who, b"k", 0).await, Ok(true));
    }

    #[tokio::test]
    async fn max_ttl_s_holds_at_its_boundary() {
        assert_eq!(MAX_TTL_S, 86_400);
        let guard = StoreReplay::new(StoreRecords::with_clock(
            crate::real_store::core().await,
            max_clock,
        ));
        let who = caller("max-ttl");
        // A ttl past the bound is cut to 86_400 s: held one second short of it...
        assert_eq!(guard.claim(&who, b"k", u64::MAX).await, Ok(true));
        MAX_NOW.store(START + 86_400 - 1, Ordering::SeqCst);
        assert_eq!(guard.claim(&who, b"k", u64::MAX).await, Ok(false));
        // ...and due at exactly 86_400 s.
        MAX_NOW.store(START + 86_400, Ordering::SeqCst);
        assert_eq!(guard.claim(&who, b"k", u64::MAX).await, Ok(true));
    }
}
