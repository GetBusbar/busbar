// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #448: `settings_words` keeps the parser's words and never the bag.

use super::settings_words;
use std::borrow::Cow;

#[test]
fn a_position_only_refusal_loses_its_position() {
    assert_eq!(
        settings_words("missing field `url` at line 1 column 2", 1, 2),
        "missing field `url`"
    );
}

#[test]
fn a_position_and_its_fragment_are_both_cut() {
    let text =
        "expected `,` or `}` at line 3 column 14\n\n\t\"url\": \"x\" \"y\"\n\t.........^.....";
    assert_eq!(settings_words(text, 3, 14), "expected `,` or `}`");
}

#[test]
fn an_error_without_a_position_is_returned_whole() {
    let text = "invalid type: null, expected a string";
    assert_eq!(settings_words(text, 0, 0), text);
    // Line 0 means no position, even when the text happens to spell one.
    let spelled = "invalid value at line 0 column 0";
    assert_eq!(settings_words(spelled, 0, 0), spelled);
}

#[test]
fn a_field_name_spelling_a_position_is_not_the_cut() {
    let text = "unknown field `x at line 2 column 5`, expected `url` at line 2 column 9";
    assert_eq!(
        settings_words(text, 2, 9),
        "unknown field `x at line 2 column 5`, expected `url`"
    );
    // The same position as the error's, but followed by neither the end nor the fragment.
    let quoted = "unknown field `y at line 2 column 9`, expected `url` at line 2 column 9";
    assert_eq!(
        settings_words(quoted, 2, 9),
        "unknown field `y at line 2 column 9`, expected `url`"
    );
}

#[test]
fn only_the_parser_s_exact_position_is_cut() {
    let text = "trailing characters at line 1 column 7";
    assert_eq!(settings_words(text, 1, 70), text);
    assert_eq!(settings_words(text, 10, 7), text);
    let padded = "trailing characters at line 01 column 7";
    assert_eq!(settings_words(padded, 1, 7), padded);
    assert_eq!(
        settings_words("trailing characters at line 1 column 7 and more", 1, 7),
        "trailing characters at line 1 column 7 and more"
    );
}

#[test]
fn a_fragment_holding_a_credential_never_reaches_the_words() {
    let credential = "sk-live-0123456789";
    let text = format!(
        "invalid escape at line 1 column 31\n\n\t\"token\": \"{credential}\\q\"\n\t........^......."
    );
    let words = settings_words(&text, 1, 31);
    assert_eq!(words, "invalid escape");
    assert!(!words.contains(credential));
    assert!(text.starts_with(&*words), "a borrowed prefix, never a copy");
}

// SETTINGS-VALUE-ECHO: serde's "invalid type"/"invalid value"/"unknown variant" texts quote the offending value
// itself, so a credential typed into the wrong field would reach the refusal and the log. The words keep the
// type words and drop the value.

const CREDENTIAL: &str = "sk-live-0123456789";

#[test]
fn a_credential_in_a_wrong_typed_field_is_not_echoed() {
    // serde_json: `{"port": "sk-live-0123456789"}` into a `u16`.
    let text = format!("invalid type: string \"{CREDENTIAL}\", expected u16 at line 1 column 29");
    let words = settings_words(&text, 1, 29);
    assert_eq!(words, "invalid type: string, expected u16");
    assert!(!words.contains(CREDENTIAL));
}

#[test]
fn a_credential_in_a_sonic_rs_type_error_is_not_echoed_by_value_or_fragment() {
    let text = format!(
        "invalid type: string \"{CREDENTIAL}\", expected u16 at line 1 column 29\n\n\t{{\"port\": \"{CREDENTIAL}\"}}\n\t.........^......."
    );
    let words = settings_words(&text, 1, 29);
    assert_eq!(words, "invalid type: string, expected u16");
    assert!(!words.contains(CREDENTIAL));
}

#[test]
fn a_credential_in_an_invalid_value_error_is_not_echoed() {
    let text = format!("invalid value: string \"{CREDENTIAL}\", expected a URL");
    let words = settings_words(&text, 0, 0);
    assert_eq!(words, "invalid value: string, expected a URL");
    assert!(!words.contains(CREDENTIAL));
}

#[test]
fn every_value_kind_keeps_its_kind_word_only() {
    for (text, words) in [
        (
            "invalid type: integer `4839201755`, expected a string",
            "invalid type: integer, expected a string",
        ),
        (
            "invalid type: floating point `4839.5`, expected a string",
            "invalid type: floating point, expected a string",
        ),
        (
            "invalid type: boolean `true`, expected a string",
            "invalid type: boolean, expected a string",
        ),
        (
            "invalid type: character `k`, expected a string",
            "invalid type: character, expected a string",
        ),
        (
            "invalid value: integer `-48392`, expected a port",
            "invalid value: integer, expected a port",
        ),
    ] {
        assert_eq!(settings_words(text, 0, 0), words, "{text}");
    }
}

#[test]
fn a_credential_in_an_unknown_variant_is_not_echoed() {
    let text =
        format!("unknown variant `{CREDENTIAL}`, expected `basic` or `bearer` at line 1 column 30");
    let words = settings_words(&text, 1, 30);
    assert_eq!(words, "unknown variant, expected `basic` or `bearer`");
    assert!(!words.contains(CREDENTIAL));
    let none = format!("unknown variant `{CREDENTIAL}`, there are no variants");
    assert_eq!(
        settings_words(&none, 0, 0),
        "unknown variant, there are no variants"
    );
}

#[test]
fn a_credential_spelling_the_expected_words_is_still_not_echoed() {
    // serde quotes a string with `{:?}`, so its own `"` is escaped; the value may still spell `, expected `.
    let text = format!("invalid type: string \"{CREDENTIAL}\\\", expected u8\", expected u16");
    let words = settings_words(&text, 0, 0);
    assert_eq!(words, "invalid type: string, expected u16");
    assert!(!words.contains(CREDENTIAL));
    let variant = format!("unknown variant `{CREDENTIAL}`, expected `a``, expected `basic`");
    let words = settings_words(&variant, 0, 0);
    assert_eq!(words, "unknown variant, expected `basic`");
    assert!(!words.contains(CREDENTIAL));
}

#[test]
fn a_path_prefixed_type_error_keeps_its_path() {
    let text = format!("auth.token: invalid type: string \"{CREDENTIAL}\", expected a map");
    assert_eq!(
        settings_words(&text, 0, 0),
        "auth.token: invalid type: string, expected a map"
    );
}

#[test]
fn an_unrecognised_unexpected_is_dropped_whole() {
    // `Unexpected::Other` is free text a Deserialize impl chose; it may be the value.
    let text = format!("invalid value: {CREDENTIAL}, expected a duration");
    let words = settings_words(&text, 0, 0);
    assert_eq!(words, "invalid value, expected a duration");
    let bare = format!("invalid type: {CREDENTIAL}");
    assert_eq!(settings_words(&bare, 0, 0), "invalid type");
}

#[test]
fn value_free_type_errors_are_kept_verbatim() {
    for text in [
        "invalid type: map, expected a string",
        "invalid type: sequence, expected u16",
        "invalid type: null, expected a string",
        "invalid type: unit value, expected a string",
        "invalid length 3, expected a pair",
        "missing field `url`",
    ] {
        assert_eq!(settings_words(text, 0, 0), text);
        assert!(
            matches!(settings_words(text, 0, 0), Cow::Borrowed(_)),
            "nothing dropped, nothing copied: {text}"
        );
    }
}
