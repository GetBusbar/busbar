// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The depth guard and the string skip answer exactly as the byte-at-a-time scans they replaced,
//! over every short input built from the bytes that steer them.

use busbar_plugin_sdk::json::{
    MAX_JSON_DEPTH, exceeds_max_depth, parse_value_bounded, past_string_body, to_string,
};

/// The byte-at-a-time depth guard the string skip replaced.
fn depth_by_bytes(bytes: &[u8], max: usize) -> bool {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// The byte-at-a-time string skip the span scanner used.
fn string_by_bytes(bytes: &[u8], body: usize) -> Option<usize> {
    let mut i = body;
    while let Some(c) = bytes.get(i) {
        match c {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

const ALPHABET: [u8; 7] = *b"\"\\{}[]a";

/// Both scans agree on `bytes`: the depth guard at small limits, the string skip from every
/// `step`-th position (and one past the end).
fn check(bytes: &[u8], step: usize) {
    for max in 0..4 {
        assert_eq!(
            exceeds_max_depth(bytes, max),
            depth_by_bytes(bytes, max),
            "depth guard, max {max}, input {:?}",
            String::from_utf8_lossy(bytes)
        );
    }
    for body in (0..=bytes.len() + 1).step_by(step) {
        assert_eq!(
            past_string_body(bytes, body),
            string_by_bytes(bytes, body),
            "string skip from {body}, input {:?}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn every_input_up_to_seven_bytes_answers_as_the_byte_scan() {
    // Each input alone, and behind 19 plain bytes: a string skip that starts in them passes its
    // byte-by-byte prefix and searches the input.
    const PLAIN: usize = 19;
    let mut input = Vec::new();
    for len in 0..=7u32 {
        for mut n in 0..ALPHABET.len().pow(len) {
            input.clear();
            input.resize(PLAIN, b'a');
            for _ in 0..len {
                input.push(ALPHABET[n % ALPHABET.len()]);
                n /= ALPHABET.len();
            }
            check(&input[PLAIN..], 1);
            check(&input, 1);
        }
    }
}

#[test]
fn long_strings_with_escapes_answer_as_the_byte_scan() {
    let mut text = br#"{"messages":[{"role":"user","content":""#.to_vec();
    for i in 0..5000u32 {
        text.extend_from_slice(match i % 7 {
            0 => br#"\""#.as_slice(),
            1 => br"\\",
            2 => b"{[",
            _ => b"plain text ",
        });
    }
    text.extend_from_slice(br#""}]}"#);
    check(&text, 97);
    // The same document cut inside its string: the guard sees an unterminated string.
    let open = text.len() - 4;
    check(&text[..open], 97);
}

#[test]
fn bounded_value_accepts_the_caller_limit_and_normalizes_the_tree() {
    let bytes = br#"{"items":0,"items":[1.2300e+45]}"#;
    let value = parse_value_bounded(bytes, 2).unwrap();
    assert_eq!(to_string(&value).unwrap(), r#"{"items":[1.2300e+45]}"#);
    assert_eq!(
        parse_value_bounded(bytes, 1).unwrap_err().message(),
        "JSON nesting exceeds 1"
    );
}

#[test]
fn bounded_value_reports_the_caller_limit_when_both_are_exceeded() {
    let caller_limit = MAX_JSON_DEPTH + 1;
    let mut bytes = vec![b'['; caller_limit];
    assert_eq!(
        parse_value_bounded(&bytes, caller_limit)
            .unwrap_err()
            .message(),
        format!("JSON nesting exceeds {MAX_JSON_DEPTH}")
    );
    bytes.push(b'[');
    assert_eq!(
        parse_value_bounded(&bytes, caller_limit)
            .unwrap_err()
            .message(),
        format!("JSON nesting exceeds {caller_limit}")
    );
}

#[test]
fn bounded_value_preserves_literal_serde_number_marker_keys() {
    let solo = br#"{"$serde_json::private::Number":"27"}"#;
    let v_solo = parse_value_bounded(solo, MAX_JSON_DEPTH).expect("solo marker key parses");
    assert!(v_solo.is_object(), "must stay an object, not a Number");
    assert_eq!(
        v_solo
            .get("$serde_json::private::Number")
            .and_then(|v| v.as_str()),
        Some("27")
    );

    let multi = br#"{"$serde_json::private::Number":"27","other":true}"#;
    let v_multi = parse_value_bounded(multi, MAX_JSON_DEPTH).expect("multi marker key parses");
    assert!(v_multi.is_object());
    assert_eq!(v_multi.get("other").and_then(|v| v.as_bool()), Some(true));
}

#[test]
fn past_string_body_swar_matches_byte_scan_on_boundaries_and_all_byte_values() {
    let mut non_special = Vec::with_capacity(254);
    for b in 0u8..=255 {
        if b != b'"' && b != b'\\' {
            non_special.push(b);
        }
    }
    for len in 0..=80usize {
        let mut buf = non_special[..len].to_vec();
        buf.push(b'"');
        for start in 0..=buf.len() + 1 {
            assert_eq!(
                past_string_body(&buf, start),
                string_by_bytes(&buf, start),
                "plain len={len} start={start}"
            );
        }
        assert_eq!(past_string_body(&non_special[..len], 0), None);
        let mut trailing_slash = non_special[..len].to_vec();
        trailing_slash.push(b'\\');
        assert_eq!(
            past_string_body(&trailing_slash, 0),
            string_by_bytes(&trailing_slash, 0),
            "trailing slash len={len}"
        );
        let mut escaped = non_special[..len].to_vec();
        escaped.extend_from_slice(br#"\"tail""#);
        for start in 0..=escaped.len() {
            assert_eq!(
                past_string_body(&escaped, start),
                string_by_bytes(&escaped, start),
                "escaped quote len={len} start={start}"
            );
        }
        let mut escaped_slash = non_special[..len].to_vec();
        escaped_slash.extend_from_slice(br#"\\""#);
        for start in 0..=escaped_slash.len() {
            assert_eq!(
                past_string_body(&escaped_slash, start),
                string_by_bytes(&escaped_slash, start),
                "escaped slash len={len} start={start}"
            );
        }
    }
    assert_eq!(past_string_body(br#"abc""#, usize::MAX), None);
}

/// The borrowed reader stops at the depth every other reader stops at.
#[test]
fn the_borrowed_reader_keeps_the_same_depth() {
    use busbar_plugin_sdk::json::{BorrowedRaw, from_slice_borrowed, from_slice_borrowed_native};
    for (depth, reads) in [(MAX_JSON_DEPTH, true), (MAX_JSON_DEPTH + 1, false)] {
        let mut bytes = vec![b'['; depth];
        bytes.resize(2 * depth, b']');
        let mut decoded = vec![0; bytes.len()];
        assert_eq!(
            from_slice_borrowed::<BorrowedRaw<'_>>(&bytes, &mut decoded).is_ok(),
            reads,
            "{depth}"
        );
        let mut decoded = vec![0; bytes.len()];
        assert_eq!(
            from_slice_borrowed_native::<BorrowedRaw<'_>>(&bytes, &mut decoded).is_ok(),
            reads,
            "{depth}, native"
        );
    }
}
