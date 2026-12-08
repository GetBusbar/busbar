// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{validate_mint_labels, MAX_LABEL_COUNT, MAX_LABEL_NAME_LEN, MAX_LABEL_VALUE_LEN};

#[test]
fn label_count_boundary_is_exact() {
    let at_cap: std::collections::BTreeMap<String, String> = (0..MAX_LABEL_COUNT)
        .map(|i| (format!("l{i}"), "v".to_string()))
        .collect();
    assert!(
        validate_mint_labels(&at_cap).is_ok(),
        "exactly MAX_LABEL_COUNT labels must be accepted"
    );

    let mut over_cap = at_cap;
    over_cap.insert("one_more".to_string(), "v".to_string());
    assert!(
        validate_mint_labels(&over_cap).is_err(),
        "MAX_LABEL_COUNT + 1 labels must be rejected"
    );
}

fn one_label(name: String, value: String) -> std::collections::BTreeMap<String, String> {
    std::collections::BTreeMap::from([(name, value)])
}

#[test]
fn max_label_name_len_admits_64_and_refuses_65() {
    assert_eq!(MAX_LABEL_NAME_LEN, 64);
    assert!(
        validate_mint_labels(&one_label("n".repeat(64), "v".into())).is_ok(),
        "a 64-char label name is accepted"
    );
    let refused = validate_mint_labels(&one_label("n".repeat(65), "v".into()))
        .expect_err("a 65-char label name is refused");
    assert!(
        refused.contains("label name is 65 chars; must be <= 64"),
        "{refused}"
    );
}

#[test]
fn max_label_value_len_admits_256_and_refuses_257() {
    assert_eq!(MAX_LABEL_VALUE_LEN, 256);
    assert!(
        validate_mint_labels(&one_label("zz_label".into(), "v".repeat(256))).is_ok(),
        "a 256-char label value is accepted"
    );
    let refused = validate_mint_labels(&one_label("zz_label".into(), "v".repeat(257)))
        .expect_err("a 257-char label value is refused");
    assert!(
        refused.contains("value is 257 chars; must be <= 256"),
        "{refused}"
    );
}

/// LIM-MAX_LABEL_NAME_LEN: a label name of exactly MAX_LABEL_NAME_LEN chars is accepted.
#[test]
fn lim_max_label_name_len_at_limit_accepted() {
    let name = "n".repeat(super::MAX_LABEL_NAME_LEN);
    let labels: std::collections::BTreeMap<String, String> =
        std::iter::once((name, "v".to_string())).collect();
    let result = validate_mint_labels(&labels);
    assert!(
        result.is_ok(),
        "a label name of exactly the bound is accepted: {result:?}"
    );
}

/// LIM-MAX_LABEL_NAME_LEN: a label name one char over MAX_LABEL_NAME_LEN is refused.
#[test]
fn lim_max_label_name_len_over_limit_refused() {
    let name = "n".repeat(super::MAX_LABEL_NAME_LEN + 1);
    let labels: std::collections::BTreeMap<String, String> =
        std::iter::once((name, "v".to_string())).collect();
    match validate_mint_labels(&labels) {
        Err(message) => assert!(
            message.contains("label name is"),
            "the refusal is the name-length bound: {message}"
        ),
        Ok(()) => panic!("a label name one char over the bound is refused"),
    }
}

/// LIM-MAX_LABEL_VALUE_LEN: a label value of exactly MAX_LABEL_VALUE_LEN chars is accepted.
#[test]
fn lim_max_label_value_len_at_limit_accepted() {
    let labels: std::collections::BTreeMap<String, String> = std::iter::once((
        "lim_label".to_string(),
        "v".repeat(super::MAX_LABEL_VALUE_LEN),
    ))
    .collect();
    let result = validate_mint_labels(&labels);
    assert!(
        result.is_ok(),
        "a label value of exactly the bound is accepted: {result:?}"
    );
}

/// LIM-MAX_LABEL_VALUE_LEN: a label value one char over MAX_LABEL_VALUE_LEN is refused.
#[test]
fn lim_max_label_value_len_over_limit_refused() {
    let labels: std::collections::BTreeMap<String, String> = std::iter::once((
        "lim_label".to_string(),
        "v".repeat(super::MAX_LABEL_VALUE_LEN + 1),
    ))
    .collect();
    match validate_mint_labels(&labels) {
        Err(message) => assert!(
            message.contains("value is"),
            "the refusal is the value-length bound: {message}"
        ),
        Ok(()) => panic!("a label value one char over the bound is refused"),
    }
}
