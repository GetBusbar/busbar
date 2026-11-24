// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::tests::gate_lock;
use super::*;

#[test]
fn a_cached_disabled_gate_does_not_resample_the_environment() {
    let _gate = gate_lock();

    ENABLED.store(1, Ordering::Relaxed);

    // An environment that would say ON: the cached answer must win without consulting it.
    let result = std::panic::catch_unwind(|| enabled_from(|| true));

    ENABLED.store(0, Ordering::Relaxed);
    assert!(
        !result.unwrap(),
        "a cached-disabled gate must answer from the cache, not re-read an environment that \
         would have said otherwise"
    );
}

#[test]
fn an_explicit_setting_during_the_environment_probe_takes_precedence() {
    let _gate = gate_lock();
    let previous = ENABLED.load(Ordering::Relaxed);

    let observed = [false, true].map(|explicit| {
        ENABLED.store(0, Ordering::Relaxed);
        let during_probe = enabled_from(|| {
            set_enabled(explicit);
            !explicit
        });
        (during_probe, enabled())
    });

    ENABLED.store(previous, Ordering::Relaxed);
    assert_eq!(observed, [(false, false), (true, true)]);
}
