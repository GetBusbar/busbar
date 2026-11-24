// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY N3: a plugin instance's `breaker:` block is the member-set block: the same
//! type, so the same keys and defaults, and the same validator, so the same refusals in the same
//! words, naming the instance.

use busbar_contract::plugin::Kind;
use busbar_kernel_breaker::cfg::{plugin_cell_cfg, TripMode};

use super::{check_member_set_breaker, check_plugin_instance_breaker};
use crate::config::sets::plugin_breaker_cfg;
use crate::config::BreakerCfg;

fn block(yaml: &str) -> BreakerCfg {
    busbar_contract::yaml::from_str(yaml).expect("the member-set breaker block reads it")
}

#[test]
fn a_plugin_instance_breaker_block_takes_the_upstream_schema_and_refusals() {
    let written = block(
        "base_cooldown_secs: 4\nmax_cooldown_secs: 60\ntrip: { mode: consecutive, consecutive_n: 5 }",
    );
    let mut errors = Vec::new();
    check_plugin_instance_breaker(Kind::Auth, "corp", &written, &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
    let cell = plugin_breaker_cfg(Kind::Auth, Some(&written));
    assert_eq!(cell.base_cooldown_secs, 4);
    assert_eq!(cell.max_cooldown_secs, 60);
    assert_eq!(cell.trip.mode, TripMode::Consecutive);
    assert_eq!(cell.trip.consecutive_n, 5);
    assert!(!cell.bench_below_trip_threshold);

    // No block: the kind's defaults. A block with no `trip:` keeps the plugin trip.
    for kind in [Kind::Auth, Kind::Store, Kind::Hook] {
        assert_eq!(
            plugin_breaker_cfg(kind, None),
            plugin_cell_cfg(kind),
            "{kind}"
        );
    }
    let cooldowns_only = plugin_breaker_cfg(Kind::Hook, Some(&block("base_cooldown_secs: 7")));
    assert_eq!(cooldowns_only.base_cooldown_secs, 7);
    assert_eq!(cooldowns_only.trip, plugin_cell_cfg(Kind::Hook).trip);

    // A key the upstream block does not take is refused by the same type.
    let unknown =
        busbar_contract::yaml::from_str::<BreakerCfg>("base_cooldown_secs: 4\nwindow_s: 3")
            .expect_err("an unknown key is refused")
            .to_string();
    assert!(unknown.contains("window_s"), "{unknown}");

    // An out-of-range block is refused with the upstream message, naming the instance.
    for invalid in [
        "base_cooldown_secs: 0",
        "base_cooldown_secs: 30\nmax_cooldown_secs: 10",
        "trip: { mode: consecutive, consecutive_n: 0 }",
    ] {
        let bad = block(invalid);
        let mut plugin = Vec::new();
        check_plugin_instance_breaker(Kind::Auth, "corp", &bad, &mut plugin);
        let mut upstream = Vec::new();
        check_member_set_breaker("auth plugin", "corp", &bad, &mut upstream);
        assert!(!plugin.is_empty(), "`{invalid}` was accepted");
        assert_eq!(plugin, upstream, "`{invalid}`");
        assert!(
            plugin[0].contains("auth plugin 'corp' breaker "),
            "{plugin:?}"
        );
    }

    // `error_rate` has nothing to divide by on a plugin instance (a healthy call is not counted),
    // so it is refused rather than accepted and never met; a `trip:` that names no mode means it.
    for no_rate in ["trip: { consecutive_n: 5 }", "trip: { mode: error_rate }"] {
        let mut errors = Vec::new();
        check_plugin_instance_breaker(Kind::Store, "durable", &block(no_rate), &mut errors);
        assert_eq!(errors.len(), 1, "`{no_rate}`: {errors:?}");
        assert!(
            errors[0].contains("store plugin 'durable' breaker trip.mode must be `consecutive`"),
            "{errors:?}"
        );
    }
}
