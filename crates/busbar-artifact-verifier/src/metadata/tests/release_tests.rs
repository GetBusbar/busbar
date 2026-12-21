// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RC1-VERSION-STRINGS (PM 24 Nov 2026): a build from `v1.6.0-rc.1` (manifests 1.6.0, `BUSBAR_RELEASE_VERSION`
//! 1.6.0-rc.1) reports 1.6.0-rc.1, and 1.5.5 < 1.6.0-rc.1 < 1.6.0 wherever this engine is compared.

use super::*;
use crate::metadata::semver::version_at_least;

const fn v(major: u16, minor: u16, patch: u16) -> EngineVersion {
    EngineVersion {
        major,
        minor,
        patch,
        _reserved: 0,
    }
}
const ANY_MIN: EngineVersion = v(0, 0, 0);
const ANY_MAX: EngineVersion = v(u16::MAX, u16::MAX, u16::MAX);

/// The stamp is what a build from the rc tag reports; an unstamped build reports its crate version.
#[test]
fn a_build_stamped_from_the_rc_tag_reports_the_rc() {
    assert_eq!(release("1.6.0", Some("1.6.0-rc.1")), "1.6.0-rc.1");
    assert_eq!(release("1.6.0", Some("1.6.0-rc.10")), "1.6.0-rc.10");
    assert_eq!(release("1.6.0", Some("1.6.0")), "1.6.0");
    assert_eq!(release("1.6.0", None), "1.6.0");
}

/// A stamp of another release is refused (a compile error where it is evaluated, for [`RELEASE`]).
#[test]
#[should_panic(expected = "BUSBAR_RELEASE_VERSION")]
fn a_stamp_of_another_release_is_refused() {
    let _ = release("1.6.0", Some("1.7.0"));
}

#[test]
fn only_the_crate_version_or_a_pre_release_of_it_stamps() {
    for good in [
        "1.6.0",
        "1.6.0-rc.1",
        "1.6.0-rc.10",
        "1.6.0-alpha",
        "1.6.0-rc-1.x",
    ] {
        assert!(stamps("1.6.0", good), "{good}");
    }
    for bad in [
        "",
        "1.6",
        "1.6.1",
        "1.7.0",
        "v1.6.0-rc.1",
        "1.6.0-",
        "1.6.0-rc..1",
        "1.6.0-rc.",
        "1.6.0.1",
        "1.6.0+b1",
        "1.6.0-rc.1+b1",
        "1.6.0-rc_1",
        "1.6.00",
        "1.6.0rc1",
        "11.6.0",
    ] {
        assert!(!stamps("1.6.0", bad), "{bad}");
    }
}

/// What this build reports: the stamp it was compiled with, else its crate version (CI builds carry no stamp).
#[test]
fn release_is_the_stamp_or_the_crate_version() {
    assert_eq!(
        RELEASE,
        option_env!("BUSBAR_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(PRE_RELEASE, RELEASE.contains('-'));
    assert!(is_engine(env!("CARGO_PKG_VERSION"), ENGINE));
    assert!(!is_engine("1.6.0", v(1, 6, 1)) && !is_engine("1.6", v(1, 6, 0)));
}

/// 1.5.5 < 1.6.0-rc.1 < 1.6.0 by the one comparator, for the version an rc build reports.
#[test]
fn the_reported_rc_orders_between_1_5_5_and_1_6_0() {
    let rc = release("1.6.0", Some("1.6.0-rc.1"));
    assert!(version_at_least(rc, "1.5.5"));
    assert!(!version_at_least("1.5.5", rc));
    assert!(!version_at_least(rc, "1.6.0"));
    assert!(version_at_least("1.6.0", rc));
    assert!(version_at_least("1.6.0-rc.2", rc) && !version_at_least(rc, "1.6.0-rc.2"));
}

/// A plugin's engine bounds are plain releases; an rc engine is above every release below its own and below it.
#[test]
fn an_rc_engine_is_compared_with_engine_bounds_as_the_rc_it_is() {
    let engine = v(1, 6, 0);
    // 1.6.0-rc.1 is not 1.6.0: a plugin that needs 1.6.0 is not admitted by the rc ...
    assert!(!in_range(engine, true, v(1, 6, 0), ANY_MAX));
    // ... and is by the final.
    assert!(in_range(engine, false, v(1, 6, 0), ANY_MAX));
    // Above every 1.5.x.
    assert!(in_range(engine, true, v(1, 5, 5), ANY_MAX));
    assert!(!in_range(engine, true, ANY_MIN, v(1, 5, 5)));
    assert!(!in_range(engine, true, ANY_MIN, v(1, 5, u16::MAX)));
    // Below 1.6.0: an engine_max of 1.6.0 admits the rc.
    assert!(in_range(engine, true, ANY_MIN, v(1, 6, 0)));
    assert!(in_range(engine, true, ANY_MIN, ANY_MAX));
    assert!(in_range(engine, false, ANY_MIN, ANY_MAX));
    assert!(!in_range(engine, false, v(1, 6, 1), ANY_MAX));
    assert!(!in_range(engine, false, ANY_MIN, v(1, 5, 9)));
}

/// The range check this engine runs is [`in_range`] over itself.
#[test]
fn this_engine_compares_as_its_release() {
    assert!(engine_in_range(ANY_MIN, ANY_MAX));
    assert_eq!(
        engine_in_range(ENGINE, ANY_MAX),
        !PRE_RELEASE,
        "an engine_min of exactly this engine's core admits a final, not a pre-release of it"
    );
    assert!(engine_in_range(ANY_MIN, ENGINE));
}
