// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! B-SDK-SECURE: `secure::SecureString`, wiped text over the shared `SecureVec`, offered to plugins so none
//! keeps its own copy. The golden is busbar-transport-webrtc's own `secure.rs` test (origin/dev 92cbcc5,
//! `a_secure_string_appends_and_prints_no_text`): the SDK type behaves as the plugin's does.

use busbar_plugin_sdk::secure::{SecureString, SecureVec};

#[test]
fn a_secure_string_appends_and_prints_no_text() {
    let mut s = SecureString::with_capacity(2);
    s.push_str("ab");
    s.push('c');
    s.push_str("def");
    assert_eq!(s.as_str(), "abcdef");
    assert_eq!(s.as_bytes(), b"abcdef");
    assert_eq!(&*s, "abcdef", "it reads as a str");
    assert_eq!(s.len(), 6);
    assert!(!s.is_empty());
    assert!(!format!("{s:?}").contains("abc"), "{s:?}");
    let owned = SecureString::from("secret").into_string();
    assert_eq!(owned, "secret");
    assert_eq!(
        SecureString::from(String::from("x")),
        SecureString::from("x")
    );
    assert_ne!(SecureString::from("x"), SecureString::from("y"));
}

#[test]
fn a_secure_string_holds_multibyte_text_and_clears() {
    let mut s = SecureString::default();
    assert!(s.is_empty());
    s.push('é');
    s.push_str("\u{1F512}");
    assert_eq!(s.as_str(), "é\u{1F512}");
    assert_eq!(s.clone().as_str(), s.as_str(), "a clone is the same text");
    s.clear();
    assert!(s.is_empty());
    assert_eq!(s.as_str(), "");
}

#[test]
fn a_secure_string_is_its_bytes_in_a_secure_vec() {
    let s = SecureString::from("key");
    let bytes: SecureVec = s.into_secure_vec();
    assert_eq!(&bytes[..], b"key");
    assert_eq!(
        SecureString::from_utf8(SecureVec::from(&b"ok"[..])).as_deref(),
        Some("ok")
    );
    assert!(SecureString::from_utf8(SecureVec::from(&[0xff_u8][..])).is_none());
}
