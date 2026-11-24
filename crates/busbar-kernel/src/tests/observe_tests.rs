// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#[test]
fn diagnostic_field_order_skips_unknown_and_repeated_keys_before_the_limit() {
    let mut diagnostic = busbar_contract::observe::PluginDiagnostic::warn("BUSBAR-1", "")
        .field("a", "1")
        .field("b", "2")
        .field("c", "3")
        .field("d", "4");
    diagnostic.order = ["missing", "d", "d", "b"].map(String::from).to_vec();
    let expected = [("d", "4"), ("b", "2"), ("a", "1"), ("c", "3")]
        .map(|(key, value)| (key.to_owned(), value.to_owned()));
    assert_eq!(diagnostic.ordered_fields(), expected);
    for limit in 0..=expected.len() {
        assert_eq!(diagnostic.ordered_fields_up_to(limit), expected[..limit]);
    }
}
