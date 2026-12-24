// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for canonical rate card identity and precision validation.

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
fn declared_classes_freeze_omitted_at_zero_but_keep_invalid_authored_unpriced() {
    let yaml = concat!(
        "config_version: 1\n",
        "auth: {chain: [anonymous]}\n",
        "pools:\n",
        "  rate_card:\n",
        "    m:\n",
        "      units:\n",
        "        input: -1\n",
        "        output: \"-0.0001\"\n",
        "        cached: \"0.0001\"\n",
        "        valid: 2\n",
        "    broken:\n",
        "      units: invalid\n",
        "    legacy_l:\n",
        "      input_utok: 2\n",
        "      cache_write_utok: -1\n",
        "  fees: {per_session: -1}\n",
    );
    let settled = crate::load::read(yaml).expect("settles");
    let decl = &[
        "input",
        "output",
        "cached",
        "valid",
        "cache_write",
        "search",
    ];
    let card = settled.rate_card_with_declared("pools", true, decl);
    let lane = card.lane("m").expect("lane m");
    assert!(lane.iter().all(|(c, _)| c != "input"), "{lane:?}");
    assert!(lane.iter().all(|(c, _)| c != "output"), "{lane:?}");
    assert!(lane.iter().all(|(c, _)| c != "cached"), "{lane:?}");
    assert!(lane.iter().any(|(c, r)| c == "valid" && *r == 2_000));
    assert!(
        lane.iter().all(|(c, _)| c != "cache_write"),
        "1.6.0 omitted class stays unpriced: {lane:?}"
    );
    let legacy_l = card.lane("legacy_l").expect("legacy_l");
    assert!(
        legacy_l.iter().all(|(c, _)| c != "cache_write"),
        "invalid authored legacy class stays unpriced: {legacy_l:?}"
    );
    assert!(
        legacy_l.iter().any(|(c, r)| c == "search" && *r == 0),
        "1.5.5 legacy omitted declared class freezes at 0: {legacy_l:?}"
    );
    let broken = card.lane("broken").expect("broken lane");
    assert!(
        broken.is_empty(),
        "malformed units stay unpriced: {broken:?}"
    );
    assert!(
        card.invalid_fees,
        "negative per_session fee must be invalid"
    );
    let plane = crate::planes::Plane {
        term: "pools".into(),
        members: Vec::new(),
        ..Default::default()
    };
    let priced = crate::money::Priced {
        term: "pools".into(),
        things: decl.iter().map(|s| (*s).to_owned()).collect(),
        legacy: true,
        ..Default::default()
    };
    let errs = settled.judge_rate_cards(&[plane], &[priced]);
    assert!(
        errs.iter().any(|e| e.contains("per_session")),
        "judge_rate_cards must reject invalid per_session fee: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("units.input")),
        "judge_rate_cards must reject invalid rate values: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("broken.units")),
        "judge_rate_cards must reject malformed units: {errs:?}"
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

#[test]
fn malformed_legacy_lanes_sum_names_utok_suffix_and_decimal_precision_boundaries() {
    let yaml = concat!(
        "config_version: 1\n",
        "auth: {chain: [anonymous]}\n",
        "pools:\n",
        "  expected_units:\n",
        "    tokens: 5\n",
        "    input: \"10000000000000000.001\"\n",
        "    output: 9000000000000.001\n",
        "  fees:\n",
        "    per_req: 5\n",
        "  rate_card:\n",
        "    typo_legacy:\n",
        "      inpt_utok: 100\n",
        "    mixed_lane:\n",
        "      units: { input: 1 }\n",
        "      output_utok: 2\n",
        "    modern_utok:\n",
        "      units:\n",
        "        custom_utok: \"100000000000000.001\"\n",
        "        input: 9000000000000.001\n",
        "        tokens: 1\n",
    );
    let settled = crate::load::read(yaml).expect("settles");
    let decl = &["input", "output", "custom_utok"];

    // Misspelled legacy key must not zero-fill declared classes, and non-legacy planes must not lift `_utok`.
    let card_legacy = settled.rate_card_with_declared("pools", true, decl);
    assert!(
        card_legacy
            .lane("typo_legacy")
            .is_some_and(|l| l.is_empty()),
        "misspelled legacy lane must stay unpriced without zero-filling: {:?}",
        card_legacy.lane("typo_legacy")
    );
    let card_non_legacy = settled.rate_card_with_declared("pools", false, decl);
    assert!(
        card_non_legacy
            .lane("typo_legacy")
            .is_some_and(|l| l.is_empty()),
        "non-legacy plane must not lift flat _utok lane"
    );

    // Modern units preserve `_utok` verbatim and decimal strings keep nano precision; imprecise floats >= 9_007_199_254_740 fail.
    let modern = card_legacy.lane("modern_utok").expect("modern_utok");
    assert!(
        modern
            .iter()
            .any(|(c, r)| c == "custom_utok" && *r == 100_000_000_000_000_001),
        "modern custom_utok must not strip _utok and must preserve exact nanos: {modern:?}"
    );
    assert!(
        modern.iter().all(|(c, _)| c != "input"),
        "imprecise bare float rate must stay unpriced: {modern:?}"
    );

    // Decimal strings in expected_units round up without f64 loss; imprecise bare floats fail.
    let exp = settled.expected_units("pools");
    assert!(
        exp.iter()
            .any(|(c, n)| c == "input" && *n == 10_000_000_000_000_001),
        "exact string expected_units must ceil without f64 loss: {exp:?}"
    );
    assert!(
        exp.iter().all(|(c, _)| c != "output"),
        "imprecise bare float expected_units must be rejected: {exp:?}"
    );

    // Validator rejects misspelled legacy keys, declared sums in rate_card/expected_units, and imprecise bare floats.
    let plane = crate::planes::Plane {
        term: "pools".into(),
        members: Vec::new(),
        ..Default::default()
    };
    let priced = crate::money::Priced {
        term: "pools".into(),
        things: decl.iter().map(|s| (*s).to_owned()).collect(),
        sums: vec!["tokens".into()],
        legacy: true,
        ..Default::default()
    };
    let errs = settled.judge_rate_cards(&[plane], &[priced]);
    assert!(
        errs.iter().any(|e| e.contains("typo_legacy.inpt_utok")),
        "validator must reject unknown legacy class: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("expected_units.tokens")),
        "validator must reject declared sum in expected_units: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("modern_utok.units.tokens")),
        "validator must reject declared sum in rate_card: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("modern_utok.units.input")),
        "validator must reject imprecise bare float rate: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("expected_units.output")),
        "validator must reject imprecise bare float expected_units: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("fees.per_req")),
        "validator must reject unknown fee key: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("mixed_lane.output_utok")),
        "validator must reject sibling legacy key alongside units: {errs:?}"
    );
    assert!(
        card_legacy.invalid_fees,
        "unknown fee key must mark invalid_fees"
    );
    assert!(
        card_legacy.lane("mixed_lane").is_some_and(|l| l.is_empty()),
        "mixed modern/legacy lane must stay unpriced"
    );
}

#[test]
fn lift_1_5_5_inherits_zero_cache_write_and_ttl_classes() {
    let yaml = concat!(
        "config_version: 1\n",
        "auth: {chain: [anonymous]}\n",
        "pools:\n",
        "  rate_card:\n",
        "    m_explicit:\n",
        "      input_utok: 2\n",
        "      cache_write_utok: 5\n",
        "    m_zero:\n",
        "      input_utok: 2\n",
        "      cache_write_utok: 0\n",
    );
    let settled = crate::load::read(yaml).expect("settles");
    let card = settled.rate_card("pools", true);
    let m_exp = card.lane("m_explicit").expect("m_explicit");
    assert_eq!(
        m_exp
            .iter()
            .find(|(c, _)| c == "cache_write")
            .map(|(_, r)| *r),
        Some(5_000)
    );
    assert_eq!(
        m_exp
            .iter()
            .find(|(c, _)| c == "cache_write_30m")
            .map(|(_, r)| *r),
        Some(5_000)
    );
    assert_eq!(
        m_exp
            .iter()
            .find(|(c, _)| c == "cache_write_12h")
            .map(|(_, r)| *r),
        Some(5_000)
    );
    let m_zero = card.lane("m_zero").expect("m_zero");
    assert_eq!(
        m_zero
            .iter()
            .find(|(c, _)| c == "cache_write")
            .map(|(_, r)| *r),
        Some(2_000)
    );
    assert_eq!(
        m_zero
            .iter()
            .find(|(c, _)| c == "cache_write_30m")
            .map(|(_, r)| *r),
        Some(2_000)
    );
    assert_eq!(
        m_zero
            .iter()
            .find(|(c, _)| c == "cache_write_12h")
            .map(|(_, r)| *r),
        Some(2_000)
    );
}

#[test]
fn a_members_own_lane_wins_over_the_wildcard_whatever_the_order() {
    let lane = |name: &str, rate: u128| (name.to_owned(), vec![("input".to_owned(), rate)]);
    let mut card = crate::RateCard {
        lanes: vec![lane("*", 7), lane("m", 3)],
        ..crate::RateCard::default()
    };
    for _ in 0..2 {
        assert_eq!(card.lane("m").map(|rates| rates[0].1), Some(3));
        assert_eq!(card.lane("other").map(|rates| rates[0].1), Some(7));
        card.lanes.reverse();
    }
    card.lanes.retain(|(name, _)| name != "*");
    assert_eq!(card.lane("other"), None);
}
