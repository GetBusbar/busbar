// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The resolved rate cards' identity: equal when rc1's structural comparison calls them equal (each plane's card
//! and fees, rates exact), whatever the text's formatting, and different when any price or fee moves.

const BASE: &str = "config_version: 1\nauth: {chain: [anonymous]}\n";

fn bytes(section: &str) -> Vec<u8> {
    crate::load::read(&format!("{BASE}{section}"))
        .expect("settles")
        .rate_card_bytes(&["pools", "tools"])
}

#[test]
fn formatting_does_not_change_the_card_and_a_price_or_fee_does() {
    let flow = bytes("pools:\n  rate_card: {m: {units: {input: 3, output: 15}}}\n");
    let block = bytes(
        "pools:\n  rate_card:\n    m:\n      units:\n        output: 15   # list\n        input: 3\n",
    );
    assert_eq!(flow, block, "only the formatting and the key order differ");
    assert_ne!(
        flow,
        bytes("pools:\n  rate_card: {m: {units: {input: 3, output: 16}}}\n")
    );
    assert_ne!(
        flow,
        bytes(
            "pools:\n  rate_card: {m: {units: {input: 3, output: 15}}}\n  fees: {per_request: 1}\n"
        )
    );
    assert_ne!(
        flow,
        bytes(
            "pools:\n  rate_card: {m: {units: {input: 3, output: 15}}}\ntools:\n  fees: {per_session: 2}\n"
        )
    );
}

#[test]
fn the_bytes_name_each_planes_card_and_fees_in_order() {
    let card = String::from_utf8(bytes(
        "pools:\n  rate_card: {m: {units: {input: 0.3}}}\n  fees: {per_request: 4}\n",
    ))
    .expect("UTF-8");
    assert_eq!(
        card,
        r#"{"pools":{"fees":{"per_request":4,"per_session":0},"rate_card":{"m":{"input":300}}},"tools":{"fees":{"per_request":0,"per_session":0},"rate_card":{}}}"#
    );
}
