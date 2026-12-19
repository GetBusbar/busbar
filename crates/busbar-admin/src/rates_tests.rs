// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `POST /ledger/amend-rate-history`'s body, judged as rc1's verb judges it before the history is asked.

use crate::rates::{correction, nanos};

const NOW: u64 = 1_800_000_000_000;

fn judged(body: &str) -> Option<busbar_engine::audit::Correction> {
    correction(body.as_bytes(), NOW).ok()
}

#[test]
fn a_correction_names_a_closed_past_window_a_reason_and_a_rate_or_a_fee() {
    let ok = judged(
        r#"{"effective_from":0,"effective_until":86400000,"reason":"typo","rates":[{"lane":"m","class":"input","micro_per_unit":0.3}]}"#,
    )
    .expect("a correction");
    assert_eq!(ok.cells, [("m".to_owned(), "input".to_owned(), 300)]);
    assert_eq!(
        (ok.from_ms, ok.until_ms, ok.reason.as_str()),
        (0, 86_400_000, "typo")
    );
    let fee = judged(r#"{"effective_from":0,"effective_until":1,"reason":"r","per_request_fee":5,"plane":"mcp"}"#)
        .expect("a fee correction");
    assert_eq!(
        (fee.per_request_fee, fee.plane.as_deref()),
        (Some(5), Some("mcp"))
    );
    for refused in [
        r#"{"effective_from":0,"reason":"r","per_request_fee":1}"#,
        r#"{"effective_from":5,"effective_until":5,"reason":"r","per_request_fee":1}"#,
        r#"{"effective_from":0,"effective_until":1800000000001,"reason":"r","per_request_fee":1}"#,
        r#"{"effective_from":0,"effective_until":1,"reason":"","per_request_fee":1}"#,
        r#"{"effective_from":0,"effective_until":1,"reason":"r"}"#,
        r#"{"effective_from":0,"effective_until":1,"reason":"r","per_request_fee":-1}"#,
        r#"{"effective_from":0,"effective_until":1,"reason":"r","per_request_fee":1,"currency":"USD"}"#,
        r#"{"effective_from":0,"effective_until":1,"reason":"r","plane":"mcp","rates":[{"lane":"m","class":"c","micro_per_unit":1}]}"#,
        r#"{"effective_from":0,"effective_until":1,"reason":"r","rates":[{"lane":"m","class":"c","micro_per_unit":1},{"lane":"m","class":"c","micro_per_unit":2}]}"#,
        r#"{"effective_from":0,"effective_until":1,"reason":"r","rates":[{"lane":"m","class":"c","micro_per_unit":0.0001}]}"#,
        r#"[1]"#,
    ] {
        assert!(judged(refused).is_none(), "{refused}");
    }
}

#[test]
fn a_micro_rate_is_exact_nano_units() {
    assert_eq!(nanos("3"), Some(3000));
    assert_eq!(nanos("0.3"), Some(300));
    assert_eq!(nanos("1e-3"), Some(1));
    assert_eq!(nanos("0.0001"), None);
    assert_eq!(nanos("-1"), None);
    assert_eq!(nanos("0"), Some(0));
}

#[test]
fn amend_rates_preserve_decimal_precision_without_binary64_rounding() {
    let ok = judged(concat!(
        r#"{"effective_from":0,"effective_until":86400000,"reason":"exact","#,
        r#""rates":[{"lane":"m","class":"input","micro_per_unit":9007199254740.993}]}"#,
    ))
    .expect("exact 16-digit nano rate must succeed");
    assert_eq!(
        ok.cells,
        [("m".to_owned(), "input".to_owned(), 9_007_199_254_740_993)]
    );
    assert!(
        judged(concat!(
            r#"{"effective_from":0,"effective_until":86400000,"reason":"subnano","#,
            r#""rates":[{"lane":"m","class":"input","micro_per_unit":9007199254740.9921}]}"#,
        ))
        .is_none(),
        "sub-nano precision hidden by binary64 rounding must be rejected"
    );
}
