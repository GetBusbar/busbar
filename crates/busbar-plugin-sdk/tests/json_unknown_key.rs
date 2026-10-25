// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RULING NO-SERDE-JSON-LEFTOVERS (b): an unknown key in config or in a patch is NAMED in the
//! refusal, with its document path, bounded in length and escaped. Every other reason stays
//! input-free.

use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Limits {
    #[serde(default)]
    request_body_max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Patch {
    #[serde(default)]
    limits: Option<Limits>,
    #[serde(default)]
    groups: Vec<Limits>,
}

const LIMITS_EXPECTED: &str = ", expected `request_body_max_bytes`";

#[test]
fn an_unknown_key_is_named_with_its_path() {
    for (text, path, key) in [
        (
            r#"{"limits":{"hook_content_max_bytes":4096}}"#,
            "limits.hook_content_max_bytes",
            "hook_content_max_bytes",
        ),
        (
            r#"{"groups":[{},{"max_inbound_concurent":5}]}"#,
            "groups[1].max_inbound_concurent",
            "max_inbound_concurent",
        ),
    ] {
        let error = busbar_plugin_sdk::json::parse::<Patch>(text.as_bytes()).expect_err(text);
        assert_eq!(error.classify(), busbar_plugin_sdk::json::Category::Data);
        assert_eq!(
            error.message(),
            format!("{path}: unknown field `{key}`{LIMITS_EXPECTED}"),
            "{text}"
        );
        let shown = error.to_string();
        assert!(shown.starts_with(&error.message()), "{shown}");
        assert!(!shown.contains('\n'), "{shown:?}");
    }
}

#[test]
fn an_unknown_key_at_the_root_is_its_own_path() {
    let error = busbar_plugin_sdk::json::parse_str::<Limits>(r#"{"worker_threads": 4}"#)
        .expect_err("unknown");
    assert_eq!(
        error.message(),
        format!("worker_threads: unknown field `worker_threads`{LIMITS_EXPECTED}")
    );
}

#[test]
fn every_reader_names_the_unknown_key() {
    let text = r#"{"limits":{"hook_content_max_bytes":4096}}"#;
    let want = format!(
        "limits.hook_content_max_bytes: unknown field `hook_content_max_bytes`{LIMITS_EXPECTED}"
    );
    let tree = busbar_plugin_sdk::json::parse_value(text.as_bytes()).expect("a tree");
    for (reader, error) in [
        (
            "parse",
            busbar_plugin_sdk::json::parse::<Patch>(text.as_bytes()).expect_err("unknown"),
        ),
        (
            "parse_str",
            busbar_plugin_sdk::json::parse_str::<Patch>(text).expect_err("unknown"),
        ),
        (
            "from_value",
            busbar_plugin_sdk::json::from_value::<Patch>(&tree).expect_err("unknown"),
        ),
        (
            "parse_foreign",
            busbar_plugin_sdk::json::parse_foreign::<Patch>(text.as_bytes()).expect_err("unknown"),
        ),
    ] {
        assert_eq!(error.message(), want, "{reader}");
    }
}

#[test]
fn a_named_key_is_escaped() {
    // A backtick, a newline, a quote, a backslash and a right-to-left override: none is printed raw.
    let text = r#"{"limits":{"a`b\n\"\\\u202e":1}}"#;
    let error = busbar_plugin_sdk::json::parse::<Patch>(text.as_bytes()).expect_err("unknown");
    let key = r#"a\u{60}b\n\"\\\u{202e}"#;
    assert_eq!(
        error.message(),
        format!("limits.{key}: unknown field `{key}`{LIMITS_EXPECTED}")
    );
    for shown in [error.to_string(), format!("{error:?}")] {
        assert!(!shown.contains('\n'), "{shown:?}");
        assert!(!shown.contains('\u{202e}'), "{shown:?}");
        assert!(shown.is_ascii(), "{shown:?}");
    }
}

/// Behind a tagged enum no path tracks the key, so it is read out of serde's text: a key that spells the end
/// of that text is still the whole key, escaped, and never forges the expected list.
#[test]
fn fix1_a_key_that_spells_the_refusal_forges_no_expected_list() {
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Inner {
        a: u64,
    }
    #[derive(Debug, Deserialize)]
    #[serde(tag = "t")]
    enum Tagged {
        One(Inner),
    }
    let Tagged::One(inner) =
        busbar_plugin_sdk::json::parse(br#"{"t":"One","a":7}"#).expect("a tagged value");
    assert_eq!(inner.a, 7);
    let error =
        busbar_plugin_sdk::json::parse::<Tagged>(br#"{"t":"One","a":7,"x`, expected INJECTED":1}"#)
            .expect_err("unknown");
    let shown = error.message();
    assert!(!shown.contains("`, expected INJECTED"), "{shown}");
    assert!(shown.contains(r"x\u{60}, expected INJECTED"), "{shown}");
}

/// A `Display` that fails is a refusal of the tree writer, as it is of the text writer, never a panic.
#[test]
fn fix1_to_value_refuses_a_failing_display() {
    struct Broken;
    impl std::fmt::Display for Broken {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            Err(std::fmt::Error)
        }
    }
    impl serde::Serialize for Broken {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.collect_str(self)
        }
    }
    let error = busbar_plugin_sdk::json::to_value(&Broken).expect_err("a failing Display");
    assert_eq!(error.message(), "error while formatting JSON value");
    let precise = "1.00000000000000000000001";
    let number = busbar_plugin_sdk::json::parse_value(precise.as_bytes()).expect("a number");
    let tree = busbar_plugin_sdk::json::to_value(&number).expect("a tree");
    assert_eq!(
        busbar_plugin_sdk::json::number_text(&tree).as_deref(),
        Some(precise)
    );
}

#[test]
fn a_named_key_is_bounded() {
    let long = "k".repeat(4096);
    let text = format!(r#"{{"limits":{{"{long}":1}}}}"#);
    let error = busbar_plugin_sdk::json::parse::<Patch>(text.as_bytes()).expect_err("unknown");
    let quoted = format!("{}...", "k".repeat(64));
    assert_eq!(
        error.message(),
        format!("limits.{quoted}: unknown field `{quoted}`{LIMITS_EXPECTED}")
    );
    assert!(error.to_string().len() < 300, "{error}");
}

#[test]
fn a_deep_path_keeps_its_tail() {
    type Deep = BTreeMap<String, BTreeMap<String, BTreeMap<String, BTreeMap<String, Patch>>>>;
    let [a, b, c, d] = ['a', 'b', 'c', 'd'].map(|letter| letter.to_string().repeat(64));
    let text = format!(r#"{{"{a}":{{"{b}":{{"{c}":{{"{d}":{{"limits":{{"stray":1}}}}}}}}}}}}"#);
    let error = busbar_plugin_sdk::json::parse::<Deep>(text.as_bytes()).expect_err("unknown");
    let message = error.message();
    let tail = format!(": unknown field `stray`{LIMITS_EXPECTED}");
    let path = message.strip_suffix(&tail).expect(&message);
    let full = format!("{a}.{b}.{c}.{d}.limits.stray");
    assert_eq!(path.len(), 256, "{path}");
    assert_eq!(path, format!("...{}", &full[full.len() - 253..]));
}

#[test]
fn other_type_refusals_stay_input_free() {
    let error = busbar_plugin_sdk::json::parse::<Patch>(
        br#"{"limits":{"request_body_max_bytes":"hunter2"}}"#,
    )
    .expect_err("a string is no u64");
    assert_eq!(
        error.message(),
        "JSON value does not match the expected type"
    );
}
