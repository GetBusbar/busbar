// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! S2: feature `codec`, the base64 / hex / percent / form / PEM helpers plugins hand-roll, once in the SDK.
//! Goldens: RFC 4648 section 10, RFC 6455's sample key, the SigV4 and authorize-URL encoders of
//! busbar-auth-sigv4 and busbar-auth-github (unreserved kept, uppercase `%XX`), `url::form_urlencoded`'s
//! byte_serialize (busbar-auth-github's token form) and busbar-auth-oauth's PKCS#8 armor.
#![cfg(feature = "codec")]

use busbar_plugin_sdk::codec::{
    base64_decode, base64_encode, base64url_decode, base64url_encode, form_urlencode, hex_decode,
    hex_lower, pem_body, percent_decode, percent_decode_lossy, percent_encode, push_base64,
    push_hex_lower, push_percent_encoded,
};

#[test]
fn base64_is_rfc_4648() {
    for (plain, coded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
        ("the sample nonce", "dGhlIHNhbXBsZSBub25jZQ=="),
    ] {
        assert_eq!(base64_encode(plain.as_bytes()), coded, "{plain}");
        assert_eq!(
            base64_decode(coded.as_bytes()).as_deref(),
            Some(plain.as_bytes()),
            "{coded}"
        );
    }
    let mut out = String::from("Basic ");
    push_base64(&mut out, b"user:pass");
    assert_eq!(out, "Basic dXNlcjpwYXNz");
    for bad in ["Zg", "Zg=", "Zh==", "Z===", "-_8=", "Zm9v\n"] {
        assert!(base64_decode(bad.as_bytes()).is_none(), "{bad:?}");
    }
}

#[test]
fn base64url_is_unpadded_out_and_either_in() {
    assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
    assert_eq!(base64_encode(&[0xfb, 0xff]), "+/8=");
    for coded in ["-_8", "-_8="] {
        assert_eq!(
            base64url_decode(coded.as_bytes()).as_deref(),
            Some(&[0xfb_u8, 0xff][..]),
            "{coded}"
        );
    }
    assert!(base64url_decode(b"+/8=").is_none());
    assert!(
        base64url_decode(b"-_9").is_none(),
        "trailing bits are refused"
    );
}

#[test]
fn hex_is_lowercase_out_and_either_case_in() {
    assert_eq!(hex_lower(&[0xde, 0xad, 0xbe, 0xef, 0x00]), "deadbeef00");
    let mut out = String::from("k:");
    push_hex_lower(&mut out, &[0x0f]);
    assert_eq!(out, "k:0f");
    assert_eq!(
        hex_decode(b"DEADbeef").as_deref(),
        Some(&[0xde_u8, 0xad, 0xbe, 0xef][..])
    );
    assert_eq!(hex_decode(b"").as_deref(), Some(&[][..]));
    for bad in ["abc", "zz", "0x00", " 00"] {
        assert!(hex_decode(bad.as_bytes()).is_none(), "{bad:?}");
    }
}

#[test]
fn percent_encoding_keeps_the_unreserved_set() {
    let text = "a b/c~-._é&=+";
    assert_eq!(
        percent_encode(text.as_bytes()),
        "a%20b%2Fc~-._%C3%A9%26%3D%2B"
    );
    let mut path = String::new();
    push_percent_encoded(&mut path, text.as_bytes(), b"/");
    assert_eq!(
        path, "a%20b/c~-._%C3%A9%26%3D%2B",
        "SigV4 keeps `/` in a path"
    );
    assert_eq!(
        form_urlencode("a b*c~é&=-._".as_bytes()),
        "a+b*c%7E%C3%A9%26%3D-._"
    );
}

#[test]
fn percent_decoding_is_strict_or_lossy_as_asked() {
    assert_eq!(
        percent_decode(b"a%20b+c%41", true).as_deref(),
        Some(&b"a b cA"[..])
    );
    assert_eq!(
        percent_decode(b"a%20b+c", false).as_deref(),
        Some(&b"a b+c"[..])
    );
    for bad in ["%4", "%zz", "a%", "%%41"] {
        assert!(percent_decode(bad.as_bytes(), true).is_none(), "{bad:?}");
    }
    assert_eq!(
        percent_decode_lossy(b"%zz%4+%41", true).as_slice(),
        b"%zz%4 A"
    );
    assert_eq!(percent_decode_lossy(b"%e9", false).as_slice(), &[0xe9]);
}

#[test]
fn a_pem_body_is_its_base64_between_matching_armor() {
    let pem = "-----BEGIN PRIVATE KEY-----\nZm9v\r\n  YmFy\n-----END PRIVATE KEY-----\n";
    assert_eq!(
        pem_body(pem, "PRIVATE KEY").as_deref(),
        Some(&b"foobar"[..])
    );
    assert!(pem_body(pem, "CERTIFICATE").is_none());
    for bad in [
        "-----BEGIN PRIVATE KEY-----\nZm9vYmFy\n",
        "Zm9vYmFy",
        "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nZm9v\n-----BEGIN X-----\nYmFy\n-----END PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----\nZm9v!\n-----END PRIVATE KEY-----",
    ] {
        assert!(pem_body(bad, "PRIVATE KEY").is_none(), "{bad:?}");
    }
}
