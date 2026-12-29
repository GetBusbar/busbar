// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::{Breaker, BreakerTripMode, Plane, BREAKER};

fn decisions() -> Plane {
    Plane {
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
    }
}

#[test]
fn error_rate_trip_fields_reach_the_set_breaker() {
    let yaml = "\
decisions:
  er:
    members: [a, b]
    breaker:
      trip:
        mode: error_rate
        threshold: 0.4
        window_secs: 45
        min_requests: 8
";
    let config = crate::load::read(yaml).expect("settles");
    let shown = format!("{:?}", config.walks(&decisions()).set_breaker);
    for want in [
        "trip_mode: ErrorRate",
        "threshold: 0.4",
        "window_secs: 45",
        "min_requests: 8",
    ] {
        assert!(shown.contains(want), "no `{want}` in {shown}");
    }
}

#[test]
fn soft_cooldown_default_follows_the_member_count() {
    let yaml = "decisions:\n  single: { members: [a] }\n  multi: { members: [a, b] }\n";
    let config = crate::load::read(yaml).expect("settles");
    let walks = config.walks(&decisions());
    let shown: Vec<String> = walks.set_breaker.iter().map(|b| format!("{b:?}")).collect();
    assert!(shown[0].contains("soft_cooldown: false"), "{}", shown[0]);
    assert!(shown[1].contains("soft_cooldown: true"), "{}", shown[1]);
}

#[test]
fn error_rate_trip_fields_are_parsed_from_config() {
    let yaml = "\
decisions:
  er:
    members: [a, b]
    breaker:
      trip:
        mode: error_rate
        threshold: 0.4
        window_secs: 45
        min_requests: 8
        consecutive_n: 4
      base_cooldown_secs: 10
      max_cooldown_secs: 60
";
    let config = crate::load::read(yaml).expect("settles");
    let walks = config.walks(&decisions());
    assert_eq!(
        walks.set_breaker,
        vec![Breaker {
            consecutive_n: 4,
            trip_mode: BreakerTripMode::ErrorRate,
            threshold: 0.4,
            window_secs: 45,
            min_requests: 8,
            base_cooldown_secs: 10,
            max_cooldown_secs: 60,
            soft_cooldown: true,
        }]
    );
}

#[test]
fn soft_cooldown_defaults_by_member_count_and_honors_override() {
    let yaml = "\
decisions:
  single:
    members: [a]
  multi:
    members: [a, b]
  multi_off:
    members: [a, b]
    breaker:
      soft_cooldown: false
  single_on:
    members: [a]
    breaker:
      soft_cooldown: true
";
    let config = crate::load::read(yaml).expect("settles");
    let walks = config.walks(&decisions());
    assert_eq!(walks.set_breaker.len(), 4);
    assert!(!walks.set_breaker[0].soft_cooldown, "single-member default");
    assert!(walks.set_breaker[1].soft_cooldown, "multi-member default");
    assert!(
        !walks.set_breaker[2].soft_cooldown,
        "explicit soft_cooldown: false on multi-member set"
    );
    assert!(
        walks.set_breaker[3].soft_cooldown,
        "explicit soft_cooldown: true on single-member set"
    );
    assert_eq!(walks.set_breaker[0], BREAKER);
}

#[test]
fn trip_only_plane_defaults_soft_cooldown_to_false_for_multi_member_sets() {
    let mut plane = decisions();
    plane.trip_only = true;
    let yaml = "\
decisions:
  multi:
    members: [a, b]
  multi_on:
    members: [a, b]
    breaker:
      soft_cooldown: true
";
    let config = crate::load::read(yaml).expect("settles");
    let walks = config.walks(&plane);
    assert_eq!(walks.set_breaker.len(), 2);
    assert!(
        !walks.set_breaker[0].soft_cooldown,
        "FB_TRIP_ONLY plane must not arm soft cooldown by default"
    );
    assert!(
        walks.set_breaker[1].soft_cooldown,
        "explicit soft_cooldown: true still overrides default"
    );
}

#[test]
fn omitted_trip_mode_with_error_rate_fields_infers_error_rate() {
    let yaml = "\
decisions:
  legacy_er:
    members: [a, b]
    breaker:
      trip:
        threshold: 0.3
        window_secs: 60
        min_requests: 20
";
    let config = crate::load::read(yaml).expect("settles");
    let walks = config.walks(&decisions());
    assert_eq!(walks.set_breaker.len(), 1);
    assert_eq!(walks.set_breaker[0].trip_mode, BreakerTripMode::ErrorRate);
    assert_eq!(walks.set_breaker[0].threshold, 0.3);
    assert_eq!(walks.set_breaker[0].window_secs, 60);
    assert_eq!(walks.set_breaker[0].min_requests, 20);
}

#[test]
fn invalid_breaker_fields_and_unknown_trip_mode_emit_3110() {
    let plane = decisions();
    let cases = [
        "decisions:\n  p: { members: [a], breaker: { trip: { mode: bogus } } }\n",
        "decisions:\n  p: { members: [a], breaker: { trip: { threshold: 80 } } }\n",
        "decisions:\n  p: { members: [a], breaker: { trip: { threshold: 0 } } }\n",
        "decisions:\n  p: { members: [a], breaker: { trip: { threshold: \"0.5\" } } }\n",
        "decisions:\n  p: { members: [a], breaker: { trip: { consecutive_n: 0 } } }\n",
        "decisions:\n  p: { members: [a], breaker: { trip: { window_secs: 0 } } }\n",
        "decisions:\n  p: { members: [a], breaker: { trip: { min_requests: 0 } } }\n",
        "decisions:\n  p: { members: [a], breaker: { base_cooldown_secs: 0 } }\n",
        "decisions:\n  p: { members: [a], breaker: { base_cooldown_secs: 60, max_cooldown_secs: 30 } }\n",
        "decisions:\n  p: { members: [a], breaker: { soft_cooldown: \"yes\" } }\n",
    ];
    for yaml in cases {
        let config = crate::load::read(yaml).expect("settles");
        let errs = config.judge_planes(std::slice::from_ref(&plane), &[]);
        assert!(
            errs.iter().any(|e| e.contains("BUSBAR-3110")),
            "expected BUSBAR-3110 for:\n{yaml}\ngot: {errs:?}"
        );
    }
}

#[test]
fn a_window_longer_than_outcomes_are_kept_is_advised() {
    let advised = |trip: &str| {
        let yaml = format!(
            "decisions:\n  er:\n    members: [a, b]\n    breaker:\n      trip: {{ {trip} }}\n"
        );
        let config = crate::load::read(&yaml).expect("settles");
        config.advisories(&[decisions()]).join("\n")
    };
    let long = advised("mode: error_rate, window_secs: 3600");
    assert!(long.contains("breaker.trip.window_secs 3600"), "{long}");
    for trip in [
        "mode: error_rate, window_secs: 1023",
        "mode: consecutive, window_secs: 3600",
    ] {
        let said = advised(trip);
        assert!(!said.contains("window_secs"), "{said}");
    }
}
