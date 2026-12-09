// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The request phase store's published bound (F3-SOURCES signoff bindings): it holds 8,192 series.

use super::*;

/// The labels of the `n`th distinct series.
fn labels_of(n: usize) -> Parsed {
    let plane = format!("p{n}");
    parse([
        ("plane", plane.as_str()),
        ("phase", crate::telemetry::RESPONSE_READY),
        ("ingress_protocol", "x"),
    ])
    .expect("labels the store accepts")
}

#[test]
fn the_request_store_holds_8192_series_and_refuses_the_8193rd_as_series_capacity() {
    assert_eq!(CAPACITY, 8192);
    let store = RequestStore::new(false);
    for n in 0..8192 {
        assert!(store.cell(&labels_of(n)).is_ok(), "series {n} is held");
    }
    assert_eq!(
        store.cell(&labels_of(8192)).err(),
        Some(2),
        "the 8,193rd series is refused"
    );
    assert_eq!(LOSS[2], "series_capacity", "reason 2 is the capacity loss");
    assert!(
        store.cell(&labels_of(0)).is_ok(),
        "a series already held is still found"
    );
}
