// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY N3 (ruling PFP-N3-CONFIG-KEY): every plugin instance's breaker is written in
//! ONE core-owned place, `plugins.breakers.<instance>`, for every kind. A block is a partial overlay:
//! each field it omits is the instance's KIND default, never the upstream one. An instance name no
//! section configures is refused, and so is a key the block does not take.

use std::collections::{BTreeMap, HashMap};

use busbar_contract::plugin::Kind;
use busbar_kernel_breaker::cfg::{plugin_cell_cfg, TripMode};

use super::check_plugin_breakers;
use crate::config::sets::plugin_breaker_cfg;
use crate::config::{Grammar, PluginBreakerCfg, PluginsCfg};

fn plugins(yaml: &str) -> Result<PluginsCfg, String> {
    busbar_contract::yaml::from_str::<PluginsCfg>(yaml).map_err(|e| e.to_string())
}

fn breakers(yaml: &str) -> BTreeMap<String, PluginBreakerCfg> {
    plugins(yaml)
        .unwrap_or_else(|e| panic!("{yaml:?} reads: {e}"))
        .breakers
}

#[test]
fn a_partial_block_keeps_the_kind_defaults() {
    // One key written for an auth instance: everything else is the AUTH default (a 2 s base), not
    // the upstream 15 s.
    let written = breakers("breakers:\n  corp:\n    max_cooldown_secs: 60\n");
    let auth = plugin_cell_cfg(Kind::Auth);
    let cfg = plugin_breaker_cfg(Kind::Auth, written.get("corp"));
    assert_eq!(cfg.max_cooldown_secs, 60);
    assert_eq!(cfg.base_cooldown_secs, auth.base_cooldown_secs);
    assert_eq!(cfg.base_cooldown_secs, 2);
    assert_eq!(cfg.trip, auth.trip);
    assert_eq!(cfg.honor_retry_after, auth.honor_retry_after);
    assert_eq!(
        cfg.bench_below_trip_threshold,
        auth.bench_below_trip_threshold
    );

    // A `trip:` that writes only the count keeps the kind's mode (consecutive) and cooldowns.
    let written = breakers("breakers:\n  durable:\n    trip: { consecutive_n: 5 }\n");
    let store = plugin_cell_cfg(Kind::Store);
    let cfg = plugin_breaker_cfg(Kind::Store, written.get("durable"));
    assert_eq!(cfg.trip.mode, TripMode::Consecutive);
    assert_eq!(cfg.trip.consecutive_n, 5);
    assert_eq!(cfg.base_cooldown_secs, store.base_cooldown_secs);
    assert_eq!(cfg.max_cooldown_secs, store.max_cooldown_secs);

    // Every field written: each is taken.
    let written = breakers(
        "breakers:\n  audit:\n    base_cooldown_secs: 4\n    max_cooldown_secs: 30\n    \
         trip: { consecutive_n: 2 }\n",
    );
    let cfg = plugin_breaker_cfg(Kind::Hook, written.get("audit"));
    assert_eq!(cfg.base_cooldown_secs, 4);
    assert_eq!(cfg.max_cooldown_secs, 30);
    assert_eq!(cfg.trip.consecutive_n, 2);
    assert_eq!(cfg.trip.mode, TripMode::Consecutive);

    // No block, or an empty one: exactly the kind's defaults, for every kind.
    let empty = breakers("breakers:\n  any: {}\n");
    for kind in Kind::ALL {
        assert_eq!(
            plugin_breaker_cfg(kind, None),
            plugin_cell_cfg(kind),
            "{kind}"
        );
        assert_eq!(
            plugin_breaker_cfg(kind, empty.get("any")),
            plugin_cell_cfg(kind),
            "{kind}"
        );
    }
    assert!(PluginsCfg::default().breakers.is_empty());
    assert!(breakers("enabled: false\n").is_empty());
}

#[test]
fn an_unknown_instance_or_key_is_refused() {
    // A key the block does not take fails the parse, naming it: no upstream-only key (`window_secs`,
    // `threshold`, `trip.mode`; a plugin cell always trips on a streak) and no key of its own.
    for (yaml, key) in [
        ("window_secs: 3", "window_secs"),
        ("honor_retry_after: false", "honor_retry_after"),
        ("trip: { mode: consecutive }", "mode"),
        ("trip: { threshold: 0.5 }", "threshold"),
        ("base_cooldown: 4", "base_cooldown"),
    ] {
        let refused = plugins(&format!("breakers:\n  corp:\n    {yaml}\n"))
            .expect_err("an unknown key is refused");
        assert!(refused.contains(key), "`{yaml}`: {refused}");
    }

    // An instance name no section configures is refused, naming the configured ones.
    let instances = BTreeMap::from([("corp", Kind::Auth), ("durable", Kind::Store)]);
    let mut errors = Vec::new();
    check_plugin_breakers(
        &breakers("breakers:\n  corp: {}\n  durable: { base_cooldown_secs: 5 }\n"),
        &instances,
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    let mut errors = Vec::new();
    check_plugin_breakers(
        &breakers("breakers:\n  crop: { base_cooldown_secs: 4 }\n"),
        &instances,
        &mut errors,
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    for word in ["plugins.breakers.crop", "`corp`", "`durable`"] {
        assert!(errors[0].contains(word), "{word}: {errors:?}");
    }

    // A block out of range is refused in the member-set words, naming the kind and the instance. It
    // is judged merged over the kind default: a base above the default 120 s ceiling is refused.
    for (yaml, words) in [
        (
            "base_cooldown_secs: 0",
            "base_cooldown_secs must be >= 1 (got 0)",
        ),
        (
            "max_cooldown_secs: 0",
            "max_cooldown_secs must be >= 1 (got 0)",
        ),
        (
            "base_cooldown_secs: 30\n    max_cooldown_secs: 10",
            "max_cooldown_secs (10) must be >= base_cooldown_secs (30)",
        ),
        (
            "base_cooldown_secs: 200",
            "max_cooldown_secs (120) must be >= base_cooldown_secs (200)",
        ),
        (
            "trip: { consecutive_n: 0 }",
            "trip.consecutive_n must be >= 1 for consecutive mode (got 0)",
        ),
    ] {
        let mut errors = Vec::new();
        check_plugin_breakers(
            &breakers(&format!("breakers:\n  corp:\n    {yaml}\n")),
            &instances,
            &mut errors,
        );
        assert!(!errors.is_empty(), "`{yaml}` was accepted");
        assert!(
            errors
                .iter()
                .all(|error| error.contains("auth plugin 'corp' breaker ")),
            "`{yaml}`: {errors:?}"
        );
        assert!(
            errors.iter().any(|error| error.contains(words)),
            "`{yaml}`: {errors:?}"
        );
    }

    // The configuration path refuses the unknown instance too: boot, reload and --validate alike.
    // N3 point 3: the resolve step carries the block as written, and the one judge the composition
    // root runs over every instance it opens (`judge_plugin_breakers`, its one enumerator's names)
    // refuses it under the code, naming the configured instances.
    let deploy = crate::config::deploy_from_yaml_str(
        "plugins:\n  breakers:\n    nosuch: { base_cooldown_secs: 4 }\n",
        &Grammar::empty(),
    )
    .expect("the document parses");
    let written = match crate::config::resolve(&deploy, &HashMap::new()) {
        Ok(resolved) => resolved.plugin_breakers.as_written().clone(),
        Err(errors) => {
            assert!(
                !errors
                    .iter()
                    .any(|error| error.contains("plugins.breakers")),
                "the resolve step leaves the instance name to the root's enumerator: {errors:?}"
            );
            deploy.plugins.breakers.clone()
        }
    };
    assert!(written.contains_key("nosuch"), "{written:?}");
    let mut refused = Vec::new();
    crate::config::judge_plugin_breakers(
        &written,
        [("corp", Kind::Auth), ("framer", Kind::Transport)],
        &mut refused,
    );
    assert_eq!(refused.len(), 1, "{refused:?}");
    for word in [
        "BUSBAR-3110",
        "plugins.breakers.nosuch",
        "`corp`",
        "`framer`",
    ] {
        assert!(refused[0].contains(word), "{word}: {refused:?}");
    }
}

/// Designer 2 on N3, point 4: self-closing is bounded. A plugin cell's cooldown ceiling written in
/// `plugins.breakers.<instance>` may not pass `PLUGIN_COOLDOWN_CEILING_SECS` (one hour): a ceiling of days
/// would be a quarantine by configuration. At the bound it is accepted; above it, refused under the same
/// code, naming the kind and the instance. A plugin states no wait of its own today (its faults record
/// none), so no plugin-stated wait can pass the ceiling either.
#[test]
fn a_plugin_cooldown_ceiling_is_bounded_at_one_hour() {
    use busbar_kernel_breaker::cfg::PLUGIN_COOLDOWN_CEILING_SECS;
    assert_eq!(PLUGIN_COOLDOWN_CEILING_SECS, 3_600);
    let instances = BTreeMap::from([("corp", Kind::Auth)]);
    let mut errors = Vec::new();
    check_plugin_breakers(
        &breakers("breakers:\n  corp: { max_cooldown_secs: 3600 }\n"),
        &instances,
        &mut errors,
    );
    assert!(errors.is_empty(), "one hour is accepted: {errors:?}");
    let mut errors = Vec::new();
    check_plugin_breakers(
        &breakers("breakers:\n  corp: { max_cooldown_secs: 3601 }\n"),
        &instances,
        &mut errors,
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("auth plugin 'corp' breaker max_cooldown_secs")
            && errors[0].contains("3600"),
        "{errors:?}"
    );
}

/// Designer 2 on N3, point 2: a block is looked up by instance name alone, and nothing refuses one
/// name configured under two kinds (an identity provider and an export, say). Such a block would
/// silently tune only the first kind found, so it is refused under the same code, naming both
/// kinds, and neither instance takes it. One name per kind is accepted as before.
#[test]
fn a_block_naming_an_instance_configured_under_two_kinds_is_refused() {
    let twin =
        "providers: {}\nidentity-providers:\n  twin: { module: verifier }\nexport:\n  twin:\n    \
                module: otlp\nplugins:\n  breakers:\n    twin: { base_cooldown_secs: 4 }\n";
    let deploy =
        crate::config::deploy_from_yaml_str(twin, &Grammar::empty()).expect("the document parses");
    let mut errors = Vec::new();
    let resolved = crate::config::plugin_breakers_of(&deploy, std::iter::empty(), &mut errors);
    assert_eq!(errors.len(), 1, "{errors:?}");
    for word in [
        "BUSBAR-3110",
        "plugins.breakers.twin",
        "two kinds",
        "auth",
        "export",
    ] {
        assert!(errors[0].contains(word), "{word}: {errors:?}");
    }
    for kind in [Kind::Auth, Kind::Export] {
        assert_eq!(
            resolved.cell_cfg(kind, "twin"),
            plugin_cell_cfg(kind),
            "the {kind} instance does not take an ambiguous block"
        );
    }

    let distinct = "providers: {}\nidentity-providers:\n  corp: { module: verifier }\nexport:\n  traces:\n    \
                    module: otlp\nplugins:\n  breakers:\n    corp: { base_cooldown_secs: 4 }\n";
    let deploy = crate::config::deploy_from_yaml_str(distinct, &Grammar::empty())
        .expect("the document parses");
    let mut errors = Vec::new();
    let resolved = crate::config::plugin_breakers_of(&deploy, std::iter::empty(), &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(resolved.cell_cfg(Kind::Auth, "corp").base_cooldown_secs, 4);
}

/// Designer 2A-sec-B K7: the faults in a row that open a plugin cell are bounded like its cooldown. A count no plugin
/// ever reaches is a breaker that never opens, by configuration: at `PLUGIN_CONSECUTIVE_CEILING` it is accepted,
/// above it refused under the same code, naming the kind and the instance.
#[test]
fn a_plugin_trip_count_is_bounded() {
    use busbar_kernel_breaker::cfg::PLUGIN_CONSECUTIVE_CEILING;
    assert_eq!(PLUGIN_CONSECUTIVE_CEILING, 100);
    let instances = BTreeMap::from([("corp", Kind::Hook)]);
    let mut errors = Vec::new();
    check_plugin_breakers(
        &breakers("breakers:\n  corp: { trip: { consecutive_n: 100 } }\n"),
        &instances,
        &mut errors,
    );
    assert!(errors.is_empty(), "the ceiling is accepted: {errors:?}");
    let mut errors = Vec::new();
    check_plugin_breakers(
        &breakers("breakers:\n  corp: { trip: { consecutive_n: 101 } }\n"),
        &instances,
        &mut errors,
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("hook plugin 'corp' breaker trip.consecutive_n")
            && errors[0].contains("100"),
        "{errors:?}"
    );
}
