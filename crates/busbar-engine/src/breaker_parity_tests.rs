// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_config::{Breaker, BreakerTripMode, BREAKER};

mod parity_transport {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Endpoints, Open};
    use busbar_plugin_sdk::records::Out;
    use busbar_plugin_sdk::transport::ConnInfo;
    use busbar_plugin_sdk::Transport;

    pub struct Idle;

    impl Open for Idle {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Idle)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    impl Transport for Idle {
        type Session = Idle;

        fn begin(&self, _h: &Host, _conn: &ConnInfo<'_>, _out: &mut Out<'_>) -> Result<Idle, Fail> {
            Ok(Idle)
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Idle, name: "engine-breaker-parity-transport");
}

mod parity_plane {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::Out;
    use busbar_plugin_sdk::types::Bytes;
    use busbar_plugin_sdk::Plane;

    pub struct Idle;
    pub struct Sess;

    impl Open for Idle {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Idle)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                .schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, "pools");
        }
    }

    impl Plane for Idle {
        type Session = Sess;

        fn request(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            _body: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<Sess, Fail> {
            Ok(Sess)
        }

        fn upstream(
            &self,
            _h: &Host,
            _s: &mut Sess,
            _target: &Target<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn piece(
            &self,
            _h: &Host,
            _s: &mut Sess,
            _from: u32,
            _exchange: u32,
            _flags: u32,
            _bytes: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, Idle, name: "engine-breaker-parity-plane");
}

fn legacy_node(names: &[&str]) -> Node {
    let tr_img = busbar_host::admit(
        busbar_host::Linked {
            alias: "engine-breaker-parity-transport",
            plugin: &parity_transport::PLUGIN,
        },
        0,
    )
    .expect("admit transport");
    let transport = Transport::open(&tr_img, "parity-tr").expect("open transport");
    let pl_img = busbar_host::admit(
        busbar_host::Linked {
            alias: "engine-breaker-parity-plane",
            plugin: &parity_plane::PLUGIN,
        },
        0,
    )
    .expect("admit plane");
    let plane = Plane::open(
        &pl_img,
        "parity-pl",
        b"{}",
        None,
        busbar_host::egress::Accept::default(),
    )
    .expect("open plane");
    let members = names
        .iter()
        .map(|&name| crate::snapshot::Member {
            name: name.to_owned(),
            provider: "mock".to_owned(),
            ..crate::snapshot::Member::default()
        })
        .collect();
    let snapshot = Snapshot {
        term: crate::snapshot::LEGACY_TERM.to_owned(),
        legacy: true,
        members,
        ..Snapshot::default()
    };
    let serving = Serving::new(snapshot, plane, Arc::new(transport));
    let binding = busbar_config::Binding {
        member: "anonymous".to_owned(),
        role: "*".to_owned(),
        grants: vec![("allowed_pools".to_owned(), vec!["*".to_owned()])],
        group: None,
        admin_scope: None,
    };
    Node::new(vec![serving]).granting(&[binding])
}

/// The breaker a two-member set takes from its `breaker:` block, read from the config as a boot does.
fn configured(breaker: &str) -> Breaker {
    let yaml = format!("decisions:\n  p:\n    members: [a, b]\n    breaker: {breaker}\n");
    let plane = busbar_config::Plane {
        term: "decisions".into(),
        protocols: vec!["jev".into()],
        members: vec!["/models/*".into()],
        groups: Vec::new(),
        catalog: true,
        adopts: Vec::new(),
        legacy: false,
        member_keys: Vec::new(),
        strict_member_keys: false,
        upstream_name_key: None,
        trip_only: false,
        can_verify_manifest: None,
    };
    let config = busbar_config::load::read(&yaml).expect("settles");
    config.walks(&plane).set_breaker[0]
}

#[test]
fn error_rate_breaker_trips_at_threshold_once_min_requests_met() {
    let lane = LaneStats::default();
    let breaker = configured(
        "{ trip: { mode: error_rate, threshold: 0.5, window_secs: 30, min_requests: 4, consecutive_n: 99 }, \
         soft_cooldown: false }",
    );

    // 3 outcomes (1 error, 2 ok): below min_requests=4, must not trip.
    for (ok, now) in [(true, 100_000), (false, 101_000), (true, 102_000)] {
        lane.enter(None, now)
            .expect("closed")
            .settle(ok, breaker, now);
    }
    assert_eq!(lane.trips.load(Ordering::Acquire), 0);
    assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 0);

    // 4th outcome is an error -> 2/4 = 0.5 >= threshold, must trip even though streak == 1 < 99.
    lane.enter(None, 103_000)
        .expect("closed")
        .settle(false, breaker, 103_000);
    assert_eq!(lane.trips.load(Ordering::Acquire), 1);
    assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 118_000);
}

#[test]
fn soft_cooldown_benches_below_threshold_only_when_enabled() {
    let off = configured("{ soft_cooldown: false }");
    let lane_off = LaneStats::default();
    lane_off
        .enter(None, 100)
        .expect("closed")
        .settle(false, off, 100);
    assert_eq!(lane_off.cooldown_until_ms.load(Ordering::Acquire), 0);
    assert!(lane_off.admits(100));

    let on = configured("{ soft_cooldown: true }");
    let lane_on = LaneStats::default();
    lane_on
        .enter(None, 100)
        .expect("closed")
        .settle(false, on, 100);
    assert_eq!(lane_on.cooldown_until_ms.load(Ordering::Acquire), 15_100);
    assert_eq!(lane_on.trips.load(Ordering::Acquire), 0);
    assert!(!lane_on.admits(100), "benched during soft cooldown");
    let lease = lane_on
        .enter(None, 15_100)
        .expect("admits after soft cooldown elapses");
    assert!(
        !lease.probe,
        "soft cooldown expiry needs no half-open probe"
    );
}

#[test]
fn stats_json_reports_cooling_separately_from_open() {
    let node = legacy_node(&["healthy-lane", "cooling-lane", "open-lane"]);
    let servings = node.servings();
    let serving = &servings[0];
    let now = lane_now_ms();

    let soft = configured("{ base_cooldown_secs: 60, soft_cooldown: true }");
    let hard = configured("{ base_cooldown_secs: 60, soft_cooldown: false }");

    serving.lanes[1]
        .enter(None, now)
        .expect("closed")
        .settle(false, soft, now);
    for _ in 0..3 {
        serving.lanes[2]
            .enter(None, now)
            .expect("closed")
            .settle(false, hard, now);
    }

    let body = node.stats_json(&Principal::Anonymous);
    let slice_for = |name: &str| {
        let start = body
            .find(&format!("\"{name}\""))
            .unwrap_or_else(|| panic!("missing lane {name} in {body}"));
        let end = body[start..].find('}').expect("closing brace") + start;
        &body[start..=end]
    };

    let healthy = slice_for("healthy-lane");
    assert!(
        healthy.contains(r#""breaker_state":"closed""#) && healthy.contains(r#""usable":true"#),
        "healthy lane: {healthy}"
    );

    let cooling = slice_for("cooling-lane");
    assert!(
        cooling.contains(r#""breaker_state":"cooling""#) && cooling.contains(r#""usable":false"#),
        "cooling lane: {cooling}"
    );

    let open = slice_for("open-lane");
    assert!(
        open.contains(r#""breaker_state":"open""#) && open.contains(r#""usable":false"#),
        "open lane: {open}"
    );
}

#[test]
fn burst_of_failures_during_soft_cooldown_still_trips_at_threshold() {
    let lane = LaneStats::default();
    let breaker = Breaker {
        consecutive_n: 3,
        base_cooldown_secs: 15,
        max_cooldown_secs: 120,
        soft_cooldown: true,
        ..BREAKER
    };

    // Three concurrent in-flight attempts entered before the first failure.
    let [a, b, c] = [(); 3].map(|()| lane.enter(None, 100).expect("closed"));
    a.settle(false, breaker, 100);
    assert!(!lane.tripped.load(Ordering::Acquire));
    assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 15_100);

    b.settle(false, breaker, 100);
    assert!(!lane.tripped.load(Ordering::Acquire));
    assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 15_100);

    c.settle(false, breaker, 100);
    assert!(
        lane.tripped.load(Ordering::Acquire),
        "third concurrent failure must trip the lane"
    );
    assert_eq!(lane.trips.load(Ordering::Acquire), 1);
}

#[test]
fn failure_after_soft_cooldown_expires_escalates_and_then_trips() {
    let lane = LaneStats::default();
    let breaker = Breaker {
        consecutive_n: 3,
        base_cooldown_secs: 15,
        max_cooldown_secs: 120,
        soft_cooldown: true,
        ..BREAKER
    };

    // Failure 1 at t=100ms -> soft cooldown 15s (until 15_100).
    lane.enter(None, 100)
        .expect("closed")
        .settle(false, breaker, 100);
    assert!(!lane.tripped.load(Ordering::Acquire));
    assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 15_100);

    // Failure 2 at t=15_100ms (after expiry) -> escalated soft cooldown 30s (until 45_100).
    lane.enter(None, 15_100)
        .expect("admits after soft cooldown")
        .settle(false, breaker, 15_100);
    assert!(!lane.tripped.load(Ordering::Acquire));
    assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 45_100);

    // Failure 3 at t=45_100ms -> reaches consecutive_n=3 and trips open.
    lane.enter(None, 45_100)
        .expect("admits after second soft cooldown")
        .settle(false, breaker, 45_100);
    assert!(lane.tripped.load(Ordering::Acquire));
    assert_eq!(lane.trips.load(Ordering::Acquire), 1);
}

#[test]
fn error_rate_window_expires_old_outcomes() {
    let lane = LaneStats::default();
    let breaker = Breaker {
        consecutive_n: 99,
        trip_mode: BreakerTripMode::ErrorRate,
        threshold: 0.5,
        window_secs: 10,
        min_requests: 3,
        base_cooldown_secs: 15,
        max_cooldown_secs: 120,
        soft_cooldown: false,
    };

    // Two failures at t=100s (below min_requests=3).
    lane.enter(None, 100_000)
        .expect("closed")
        .settle(false, breaker, 100_000);
    lane.enter(None, 101_000)
        .expect("closed")
        .settle(false, breaker, 101_000);
    assert!(!lane.tripped.load(Ordering::Acquire));

    // Advance past window_secs=10 to t=120s: old failures expired, so 1 failure must not trip.
    lane.enter(None, 120_000)
        .expect("closed")
        .settle(false, breaker, 120_000);
    assert!(
        !lane.tripped.load(Ordering::Acquire),
        "expired failures must not count toward error_rate trip"
    );
}

#[test]
fn shared_lane_tracks_consecutive_pool_successes_for_error_rate_pool() {
    let lane = LaneStats::default();
    lane.tracks_error_rate.store(true, Ordering::Relaxed);

    let consecutive = Breaker {
        consecutive_n: 10,
        trip_mode: BreakerTripMode::Consecutive,
        soft_cooldown: false,
        ..BREAKER
    };
    let error_rate = Breaker {
        consecutive_n: 99,
        trip_mode: BreakerTripMode::ErrorRate,
        threshold: 0.5,
        window_secs: 30,
        min_requests: 5,
        soft_cooldown: false,
        ..BREAKER
    };

    // 10 successes and 2 failures through the consecutive pool.
    for i in 0..10u64 {
        lane.enter(None, 100_000 + i * 100).expect("closed").settle(
            true,
            consecutive,
            100_000 + i * 100,
        );
    }
    for i in 0..2u64 {
        lane.enter(None, 102_000 + i * 100).expect("closed").settle(
            false,
            consecutive,
            102_000 + i * 100,
        );
    }

    // One failure through the error_rate pool sees 3/13 (~23%) < 50%, so it must not trip.
    lane.enter(None, 103_000)
        .expect("closed")
        .settle(false, error_rate, 103_000);
    assert!(
        !lane.tripped.load(Ordering::Acquire),
        "successes from consecutive pool must count in shared error_rate window"
    );
}

#[test]
fn health_probe_recover_does_not_wipe_untripped_error_rate_window() {
    let lane = LaneStats::default();
    let breaker = Breaker {
        consecutive_n: 99,
        trip_mode: BreakerTripMode::ErrorRate,
        threshold: 0.5,
        window_secs: 30,
        min_requests: 4,
        base_cooldown_secs: 15,
        max_cooldown_secs: 120,
        soft_cooldown: false,
    };

    // 3 failures (not yet tripped, not cooling).
    for i in 0..3u64 {
        lane.enter(None, 100_000 + i * 1000)
            .expect("closed")
            .settle(false, breaker, 100_000 + i * 1000);
    }
    assert!(!lane.tripped.load(Ordering::Acquire));

    // A good health probe calls recover() on an untripped, non-cooling lane.
    lane.recover();

    // 4th failure must still see 4/4 >= 0.5 and trip.
    lane.enter(None, 104_000)
        .expect("closed")
        .settle(false, breaker, 104_000);
    assert!(
        lane.tripped.load(Ordering::Acquire),
        "health probe on untripped lane must not wipe error_rate window"
    );
}

#[test]
fn success_during_active_soft_cooldown_keeps_has_failures_so_probe_can_recover() {
    let lane = LaneStats::default();
    let breaker = Breaker {
        consecutive_n: 3,
        base_cooldown_secs: 15,
        max_cooldown_secs: 120,
        soft_cooldown: true,
        ..BREAKER
    };

    let [in_flight_ok, fail] = [(); 2].map(|()| lane.enter(None, 100).expect("closed"));
    fail.settle(false, breaker, 100);
    assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 15_100);

    // Concurrent success arrives while soft cooldown is still active.
    in_flight_ok.settle(true, breaker, 200);
    assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 15_100);
    assert!(
        lane.has_failures.load(Ordering::Acquire),
        "has_failures must stay true while cooldown_until_ms is non-zero"
    );

    // Health probe recover() can now lift the active soft cooldown.
    lane.recover();
    assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 0);
    assert!(!lane.has_failures.load(Ordering::Acquire));
}
