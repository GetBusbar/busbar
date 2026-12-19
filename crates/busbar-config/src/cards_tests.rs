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

#[test]
fn fractional_expected_units_oversized_rates_oversized_fees_and_legacy_invalid_cache_write() {
    let yaml = concat!(
        "config_version: 1\n",
        "auth: {chain: [anonymous]}\n",
        "pools:\n",
        "  expected_units:\n",
        "    input: 0.5\n",
        "    output: 1.2\n",
        "    bad: -1\n",
        "  rate_card:\n",
        "    legacy_m:\n",
        "      input_utok: 0\n",
        "      cache_write_utok: -1\n",
        "    huge_m:\n",
        "      units:\n",
        "        input: 18446744073709552\n",
        "  fees:\n",
        "    per_session: 9223372036854775808\n",
        "    per_request: null\n",
    );
    let settled = crate::load::read(yaml).expect("settles");
    let exp = settled.expected_units("pools");
    assert!(
        exp.iter().any(|(c, n)| c == "input" && *n == 1),
        "0.5 must round up to 1: {exp:?}"
    );
    assert!(
        exp.iter().any(|(c, n)| c == "output" && *n == 2),
        "1.2 must round up to 2: {exp:?}"
    );
    assert!(
        exp.iter().all(|(c, _)| c != "bad"),
        "negative expected_units must not be admitted: {exp:?}"
    );
    let card = settled.rate_card("pools", true);
    let legacy = card.lane("legacy_m").expect("legacy_m");
    assert!(
        legacy.iter().all(|(c, _)| c != "cache_write"),
        "invalid authored cache_write_utok must not be overwritten by lift_1_5_5: {legacy:?}"
    );
    let huge = card.lane("huge_m").expect("huge_m");
    assert!(
        huge.iter().all(|(c, _)| c != "input"),
        "rate overflowing u64 nanos must stay unpriced: {huge:?}"
    );
    let plane = crate::planes::Plane {
        term: "pools".into(),
        members: Vec::new(),
        ..Default::default()
    };
    let priced = crate::money::Priced {
        term: "pools".into(),
        things: vec!["input".into(), "output".into(), "cache_write".into()],
        legacy: true,
        ..Default::default()
    };
    let errs = settled.judge_rate_cards(&[plane], &[priced]);
    assert!(
        errs.iter().any(|e| e.contains("expected_units.bad")),
        "{errs:?}"
    );
    assert!(errs.iter().any(|e| e.contains("per_session")), "{errs:?}");
    assert!(errs.iter().any(|e| e.contains("per_request")), "{errs:?}");
    assert!(
        errs.iter().any(|e| e.contains("huge_m.units.input")),
        "{errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("legacy_m.cache_write_utok")),
        "{errs:?}"
    );
}
