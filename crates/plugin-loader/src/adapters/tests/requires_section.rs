// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_REQUIRES_SECTION (ENGINE-DESCRIBE-REQUIRES-SECTION): a described plane names the top-level config sections
//! it requires a document to carry (the llm plane: `providers`). The loader keeps them in declared order, refuses a
//! malformed name, a repeat and more than MAX_REQUIRED_SECTIONS, and a describe written without it still loads.

use crate::adapters::plane::{decode_describe, DescribeInvalid, MAX_REQUIRED_SECTIONS};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};

const POST: u32 = 1 << 2;

fn describe(stated: &[&str]) -> Result<Vec<Box<str>>, DescribeInvalid> {
    let mut r = Reply::new();
    let rec = p::RouteRec {
        route: 1,
        methods: POST,
        flags: 0,
        auth: p::AUTH_PRINCIPAL,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/v1/x").unwrap();
    let mut admission = Vec::new();
    for word in [1u32, 2, 2, 1] {
        admission.extend_from_slice(&word.to_le_bytes());
    }
    admission.extend_from_slice(b"pool");
    r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
    for section in stated {
        r.put_text(t::D_REQUIRES_SECTION, section).unwrap();
    }
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0).map(|d| d.required_sections)
}

#[test]
fn stated_sections_are_kept_in_declared_order() {
    assert_eq!(
        describe(&["providers", "pools"]),
        Ok(vec!["providers".into(), "pools".into()])
    );
}

#[test]
fn a_describe_without_the_item_still_loads_and_requires_nothing() {
    assert_eq!(describe(&[]), Ok(Vec::new()));
}

#[test]
fn a_malformed_repeated_or_excess_section_is_refused() {
    let bad = Err(DescribeInvalid("describe.requires_section"));
    let long = "a".repeat(33);
    for name in ["", "Providers", "1providers", "pro-viders", long.as_str()] {
        assert_eq!(describe(&[name]), bad, "{name:?}");
    }
    assert_eq!(describe(&["providers", "providers"]), bad, "none twice");
    let many: Vec<String> = (0..=MAX_REQUIRED_SECTIONS)
        .map(|i| format!("s{i}"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(describe(&many), bad, "at most {MAX_REQUIRED_SECTIONS}");
    assert!(describe(&many[..MAX_REQUIRED_SECTIONS]).is_ok());
}
