// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hosted-login cookie decoder on the browser's untrusted cookie value: it never panics, a
//! sealed body reaches the JSON parse behind the MAC, and a cookie sealed under one state key is
//! never accepted under another.
//!
//! Input: one mode byte, eight bytes of Unix time (little endian), then the cookie (mode even: the
//! raw value as sent) or the cookie body (mode odd: sealed here, then decoded).

#![forbid(unsafe_code)]
#![no_main]

use busbar_core_oauth2::hosted_login_fuzz::{decode, seal_body};
use libfuzzer_sys::fuzz_target;

/// The harness's state-key material and a second, different one.
const KEY: &[u8] = b"busbar-engine-fuzz login state key";
const OTHER_KEY: &[u8] = b"busbar-engine-fuzz other login state key";

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let Some((now, body)) = rest.split_first_chunk::<8>() else {
        return;
    };
    let now = u64::from_le_bytes(*now);
    if mode & 1 == 0 {
        if let Ok(raw) = std::str::from_utf8(body) {
            let _ = decode(KEY, now, raw);
        }
    } else {
        let cookie = seal_body(KEY, body);
        let _ = decode(KEY, now, &cookie);
        assert!(
            !decode(OTHER_KEY, now, &cookie),
            "a login cookie sealed under one state key was accepted under another"
        );
    }
});
