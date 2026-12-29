// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Side tests of the matcher over needles that share a long prefix.

use super::*;

/// `count` tokens that share a header longer than the widest hash window.
fn tokens(count: usize) -> Vec<String> {
    let header = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxl";
    (0..count).map(|n| format!("{header}{n:08}")).collect()
}

fn scrub(needles: &[String]) -> Scrub {
    Scrub::from_needles(needles.iter().map(String::as_bytes))
}

#[test]
fn a_shared_long_prefix_costs_a_search_by_halves() {
    let tokens = tokens(1_024);
    let s = scrub(&tokens);
    let near = format!("{}x ", &tokens[0][..tokens[0].len() - 1]);
    let text = near.repeat(16);
    let compares = tests::compares_of(&s, &text);
    // One search per occurrence: 2^10 needles, so 11 looks, not 1,024.
    assert!(compares <= 4 * text.len(), "{compares}");
    assert!(compares <= 16 * 16 + text.len(), "{compares}");
    assert!(!s.holds(&text));
    for token in [&tokens[0], &tokens[511], &tokens[1_023]] {
        assert_eq!(s.text(&format!("a {token} b")), "a *** b");
    }
}

/// Needles that are prefixes of each other, and needles sorted between a text and its longest match.
#[test]
fn the_longest_needle_of_one_bucket_wins_and_a_nearer_one_does_not_hide_it() {
    let stem = "s".repeat(40);
    let with = |tail: &str| format!("{stem}{tail}");
    let needles = [
        with(""),
        with("b"),
        with("bbb"),
        with("bbbz"),
        with("bbc"),
        with("c"),
    ];
    let s = scrub(&needles);
    for (text, want) in [
        (with(""), "***"),
        (with("a"), "***a"),
        (with("b"), "***"),
        (with("bb"), "***b"),
        (with("bbb"), "***"),
        // The last needle not past these is `bbbz`, then `bbc`: both miss, and hide `bbb` and `b`.
        (with("bbb~"), "***~"),
        (with("bbd"), "***bd"),
        (with("cz"), "***z"),
        (with("~"), "***~"),
    ] {
        assert_eq!(s.text(&text), want, "{text}");
    }
    assert!(!s.holds(&stem[..39]));
}
