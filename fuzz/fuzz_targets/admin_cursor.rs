// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin list `cursor` decoder on a client's untrusted query value: it never panics, and a
//! cursor it reads encodes back to one that decodes to the same operation, filter and key.

#![forbid(unsafe_code)]
#![no_main]

use busbar_core_admin::v1::json::cursor::fuzz_entry::{decode, encode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    if let Some((op, filter, key)) = decode(raw) {
        let again = encode(op, filter, &key);
        assert_eq!(
            decode(&again),
            Some((op, filter, key)),
            "admin cursor does not round-trip"
        );
    }
});
