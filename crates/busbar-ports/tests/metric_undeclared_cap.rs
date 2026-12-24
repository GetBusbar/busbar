// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::atomic::{AtomicUsize, Ordering};

use busbar_plugin_sdk::types::KindCode;
use busbar_ports::metric::Recorder;

static UNDECLARED_AUDITS: AtomicUsize = AtomicUsize::new(0);

fn count_audit(_kind: &'static str, _instance: &str, reason: &str) {
    if reason == "plugin_metric_undeclared" {
        UNDECLARED_AUDITS.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn undeclared_metric_ids_are_capped_per_instance() {
    UNDECLARED_AUDITS.store(0, Ordering::Relaxed);
    let recorder = Recorder::new(count_audit);
    let instance = recorder.instance(KindCode::Plane, "noisy");

    // Repeated observations of the same undeclared id are audited once.
    instance.record(0, 1, 1.0, &[]);
    instance.record(0, 1, 1.0, &[]);
    assert_eq!(UNDECLARED_AUDITS.load(Ordering::Relaxed), 1);

    // Distinct undeclared ids must stop allocating and auditing once the per-instance cap is reached.
    for id in 0..1_000u32 {
        instance.record(id, 1, 1.0, &[]);
    }
    assert_eq!(UNDECLARED_AUDITS.load(Ordering::Relaxed), 256);

    // Repeating an already-seen id at the cap still produces no new audit.
    instance.record(0, 1, 1.0, &[]);
    assert_eq!(UNDECLARED_AUDITS.load(Ordering::Relaxed), 256);
}
