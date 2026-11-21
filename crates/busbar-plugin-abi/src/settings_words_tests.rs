// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #448: `settings_words` keeps the parser's words and never the bag.

use super::settings_words;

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
    assert!(text.starts_with(words), "a borrowed prefix, never a copy");
}
