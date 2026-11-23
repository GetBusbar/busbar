// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! POOL_HEALTH's live reader (IF §8.6): the plane seats' answer is the SERVING generation's lane state, read
//! through the process's `AppHandle`, never a generation the seat was built beside.

use std::sync::Arc;

use busbar_kernel as kernel;
use busbar_plugin_abi::fail::refused::{R_NOT_FOUND, R_UNSUPPORTED};
use kernel::host_services::KernelServices;
use kernel::plane_driver::port_intents::PoolHealth;
use kernel::plane_driver::port_services::PoolHealthRead;
use kernel::state::AppHandle;

use super::misc_ingress_terminal::deployment;

#[tokio::test]
async fn pool_health_reads_the_serving_generations_live_lanes() {
    let pool = "pool-health-live";
    let app = deployment(pool).await;
    let members = app.engine_tables_view().member_set_members(pool);
    let &[(lane, _weight)] = members.as_slice() else {
        panic!("the deployment's pool has its one member: {members:?}");
    };
    let handle = Arc::new(AppHandle::new(Arc::clone(&app)));
    let serving = KernelServices::default();
    let reader = serving.plane_pools();

    assert_eq!(
        reader.pool_health(pool),
        Err(R_UNSUPPORTED),
        "before the root binds the serving handle no generation answers"
    );
    reader.bind(&handle);

    assert_eq!(
        reader.pool_health(pool),
        Ok(PoolHealth {
            usable: true,
            inflight: 0,
            trip_count: 0,
        }),
        "a fresh pool: its member can take a call, nothing running, no trip"
    );
    assert_eq!(
        reader.pool_health("pool-health-absent"),
        Err(R_NOT_FOUND),
        "a pool the serving generation does not configure"
    );

    let permit = app
        .store
        .try_acquire(lane)
        .expect("a fresh lane has a free permit");
    assert_eq!(
        reader.pool_health(pool).map(|health| health.inflight),
        Ok(1),
        "the call running on the member is counted live"
    );
    drop(permit);

    assert!(
        app.store
            .record_hard_down_all_cells(lane, "pool-health test", kernel::store::now()),
        "the member's breaker was closed: this is its first trip"
    );
    assert_eq!(
        reader.pool_health(pool),
        Ok(PoolHealth {
            usable: false,
            inflight: 0,
            trip_count: 1,
        }),
        "a pool whose only member is down is not usable, and its member's trip is counted"
    );

    // A reload's kernel shares the one reader, and every read follows the generation the handle serves now.
    let reload = KernelServices::default().sharing_plane_pools(&serving);
    let next_pool = "pool-health-next";
    handle.swap(deployment(next_pool).await).await;
    for reader in [serving.plane_pools(), reload.plane_pools()] {
        assert_eq!(
            reader.pool_health(pool),
            Err(R_NOT_FOUND),
            "the retired generation's pool is no longer answered"
        );
        assert_eq!(
            reader.pool_health(next_pool),
            Ok(PoolHealth {
                usable: true,
                inflight: 0,
                trip_count: 0,
            }),
            "the published generation's pool is"
        );
    }
}
