// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The neutral recorder declaration and its supported version.

#[test]
fn recorder_protocol_requires_an_explicit_supported_version() {
    use crate::export_calls::{recorder_protocol, RecorderRequirements, EXT_RECORDER_REQUIREMENTS};
    use crate::extensions::encode;
    assert_eq!(recorder_protocol(&[]), Ok(false));
    assert_eq!(
        recorder_protocol(&encode(&[(EXT_RECORDER_REQUIREMENTS, b"1")])),
        Ok(true)
    );
    assert!(recorder_protocol(&encode(&[
        (EXT_RECORDER_REQUIREMENTS, b"1"),
        (EXT_RECORDER_REQUIREMENTS, b"2"),
    ]))
    .is_err());
    for wrong in [b"2".as_slice(), b"true", b"null", b"{}", b"\"1\""] {
        assert!(recorder_protocol(&encode(&[(EXT_RECORDER_REQUIREMENTS, wrong)])).is_err());
    }
    assert!(crate::json::parse_str::<RecorderRequirements>(
        r#"{"retention_seconds":1,"key_gauge_limit":0,"buffer_seconds":4}"#
    )
    .is_err());
    assert!(crate::json::parse_str::<RecorderRequirements>(r#"{"retention_seconds":1}"#).is_err());
    assert!(RecorderRequirements {
        retention_seconds: 0,
        key_gauge_limit: 0
    }
    .validate()
    .is_err());
}

/// PROM-RECORDER: a public setting the image's schema marks states that recorder field for the
/// instance; a setting left out keeps the declaration; a mark on a non-public setting, a mark
/// naming no field and a value that is not an unsigned integer are refused.
#[test]
fn a_marked_public_setting_states_the_recorder_field() {
    use crate::export_calls::{recorder_marks, RecorderRequirements, RECORDER_SETTING};
    use crate::json::JsonContainerTrait as _;
    let schema = crate::json::json!({"properties": {
        "buffer_seconds": {"type": "integer", "x-busbar-public": true, RECORDER_SETTING: "retention_seconds"},
        "key_gauge_limit": {"type": "integer", "x-busbar-public": true, RECORDER_SETTING: "key_gauge_limit"},
        "other": {"type": "integer", "x-busbar-public": true}
    }});
    let mut marks = recorder_marks(&schema).expect("public marks are accepted");
    marks.sort();
    assert_eq!(
        marks,
        [
            ("buffer_seconds".to_owned(), "retention_seconds".to_owned()),
            ("key_gauge_limit".to_owned(), "key_gauge_limit".to_owned()),
        ]
    );
    let declared = RecorderRequirements {
        retention_seconds: 0,
        key_gauge_limit: 2000,
    };
    let settings = |value: crate::json::Value| value.as_object().cloned().expect("object");
    assert_eq!(
        declared.with_settings(
            &marks,
            &settings(crate::json::json!({"buffer_seconds": 60}))
        ),
        Ok(RecorderRequirements {
            retention_seconds: 60,
            key_gauge_limit: 2000,
        })
    );
    assert_eq!(
        declared.with_settings(
            &marks,
            &settings(crate::json::json!({"buffer_seconds": 30, "key_gauge_limit": 5}))
        ),
        Ok(RecorderRequirements {
            retention_seconds: 30,
            key_gauge_limit: 5,
        })
    );
    assert!(declared
        .with_settings(
            &marks,
            &settings(crate::json::json!({"buffer_seconds": "60"}))
        )
        .is_err());
    assert!(declared
        .with_settings(
            &[("x".to_owned(), "nothing".to_owned())],
            &settings(crate::json::json!({"x": 1}))
        )
        .is_err());
    let optional_unknown = recorder_marks(&crate::json::json!({"properties": {
        "optional": {"x-busbar-public": true, RECORDER_SETTING: "nothing"}
    }}))
    .unwrap();
    assert!(declared
        .with_settings(&optional_unknown, &settings(crate::json::json!({})))
        .is_err());
    assert!(recorder_marks(&crate::json::json!({"properties": {
        "buffer_seconds": {"type": "integer", RECORDER_SETTING: "retention_seconds"}
    }}))
    .is_err());
    assert!(recorder_marks(&crate::json::json!({"properties": {
        "buffer_seconds": {"type": "integer", "x-busbar-public": true, RECORDER_SETTING: 1}
    }}))
    .is_err());
}

/// FIX-PROM-RETENTION: the instance's settings reach the recorder as the kernel's own tree
/// (`serde_json` with `arbitrary_precision`, a number held as its lexeme) carried into the JSON
/// facade through `stated_settings`. An integer the operator wrote, `buffer_seconds: 60`, is an unsigned
/// integer there as it is anywhere else: it must not be refused as one that is not.
#[test]
fn a_kernel_tree_integer_states_the_recorder_field() {
    use crate::export_calls::RecorderRequirements;
    let marks = vec![
        ("buffer_seconds".to_owned(), "retention_seconds".to_owned()),
        ("key_gauge_limit".to_owned(), "key_gauge_limit".to_owned()),
    ];
    let declared = RecorderRequirements {
        retention_seconds: 0,
        key_gauge_limit: 2000,
    };
    // The kernel tree serializes each number as its one-member lexeme token.
    let kernel = crate::json::json!({
        "buffer_seconds": {"$serde_json::private::Number": "60"},
        "key_gauge_limit": {"$serde_json::private::Number": "7"},
    });
    let stated = crate::export_calls::stated_settings(&kernel).expect("carried into the facade");
    assert_eq!(
        declared.with_settings(&marks, &stated),
        Ok(RecorderRequirements {
            retention_seconds: 60,
            key_gauge_limit: 7,
        })
    );
    let fraction = crate::json::json!({"buffer_seconds": {"$serde_json::private::Number": "60.5"}});
    let stated = crate::export_calls::stated_settings(&fraction).expect("carried into the facade");
    assert!(declared.with_settings(&marks, &stated).is_err());
}

#[test]
fn a_settings_number_token_only_accepts_json_numbers() {
    for lexeme in ["true", "null", "{}", "[]", "\"word\""] {
        let settings = crate::json::json!({"nested": [{"$serde_json::private::Number": lexeme}]});
        assert!(
            crate::export_calls::stated_settings(&settings).is_err(),
            "{lexeme}"
        );
    }
}
