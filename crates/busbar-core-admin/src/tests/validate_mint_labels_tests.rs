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
