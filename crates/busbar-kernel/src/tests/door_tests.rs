// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn usage(
    input: u64,
    output: u64,
    read: Option<u64>,
    write: Option<u64>,
) -> busbar_contract::billing::TokenUsage {
    busbar_contract::billing::TokenUsage {
        input,
        output,
        cache_read: read,
        cache_creation: write,
        ..Default::default()
    }
}

#[test]
fn the_metering_row_counts_its_request_and_carries_no_card_instant() {
    let u = usage(7, 2, Some(1), None);
    let row = metering_row("k1".into(), "lane-a".into(), "prov".into(), Some(&u));
    assert_eq!(
        (
            row.key_id.as_str(),
            row.lane.as_str(),
            row.provider.as_str()
        ),
        ("k1", "lane-a", "prov")
    );
    // Every count under its class; a zero count is not carried.
    assert_eq!(
        row.usage_units,
        std::collections::BTreeMap::from([
            ("cache_read".to_string(), 1),
            ("input".to_string(), 7),
            ("output".to_string(), 2),
        ])
    );
    assert_eq!((row.requests, row.billable_requests), (1, 1));
    assert_eq!(row.priced_from_ms, 0);
    let empty = metering_row("k1".into(), "lane-a".into(), "prov".into(), None);
    assert_eq!((empty.usage_units.is_empty(), empty.requests), (true, 1));
}
