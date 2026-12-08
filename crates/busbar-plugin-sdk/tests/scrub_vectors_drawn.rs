// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Aikido 59717000 (leaked_secret, `host_side/scrub.rs`): the URL, query and header scrub test
//! (`c_scrub_masks_url_userinfo_credential_params_and_authorization`) feeds the scrubber credentials drawn at run
//! time, never committed credential-shaped literals. Each userinfo password, credential-named query value and
//! `Authorization`/`Proxy-Authorization` credential in its input is a `{..}` format argument.

const SOURCE: &str = include_str!("../src/host_side/scrub.rs");
const TEST_FN: &str = "fn c_scrub_masks_url_userinfo_credential_params_and_authorization()";

/// The scrub test's input: its body up to its first assertion.
fn input() -> &'static str {
    let start = SOURCE
        .find(TEST_FN)
        .expect("the URL/query/header scrub test is in host_side/scrub.rs");
    let body = &SOURCE[start + TEST_FN.len()..];
    let body = &body[..body.find("#[test]").unwrap_or(body.len())];
    &body[..body
        .find("assert_eq!")
        .expect("the scrub test asserts its output")]
}

/// The text after each `marker` in `text`, up to whitespace or the first of `stop`.
fn after<'a>(text: &'a str, marker: &str, stop: &[char]) -> Vec<&'a str> {
    text.match_indices(marker)
        .map(|(at, _)| {
            let value = &text[at + marker.len()..];
            &value[..value
                .find(|c: char| c.is_whitespace() || stop.contains(&c))
                .unwrap_or(value.len())]
        })
        .collect()
}

#[test]
fn the_scrub_url_query_and_header_credentials_are_drawn_at_run_time() {
    let input = input();
    let mut slots: Vec<(&str, &str)> = Vec::new();
    for authority in after(input, "://", &['/', '?', '#', '"', '\\']) {
        if let Some((_, pass)) = authority
            .rsplit_once('@')
            .and_then(|(userinfo, _)| userinfo.split_once(':'))
        {
            slots.push(("userinfo password", pass));
        }
    }
    for marker in ["token=", "API_KEY=", "sig="] {
        for value in after(input, marker, &['&', ';', '#', '"', '\\']) {
            slots.push((marker, value));
        }
    }
    for marker in ["Bearer ", "Basic "] {
        for value in after(input, marker, &['"', '\\']) {
            slots.push((marker, value));
        }
    }
    assert_eq!(
        slots.len(),
        6,
        "the scrub test's input states a userinfo password, three credential parameters and two header credentials: {slots:?}"
    );
    let literal: Vec<_> = slots
        .iter()
        .filter(|(_, value)| !(value.starts_with('{') && value.ends_with('}')))
        .collect();
    assert!(
        literal.is_empty(),
        "committed credential literals in the scrub test (draw them at run time): {literal:?}"
    );
}
