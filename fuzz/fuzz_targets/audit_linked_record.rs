// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The audit chain's journal-body decoder on untrusted bytes: it never panics, and a record it
//! reads goes through chain verification without panicking.

#![forbid(unsafe_code)]
#![no_main]

use busbar_kernel_audit::linked_record::{chain_record_from_journal_body, verify_chained_rows};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(Some(record)) = chain_record_from_journal_body(data, &|_: &str| None) {
        // Result is the decoder's verdict on a forged one-record chain; the target checks only
        // that judging it never panics.
        let _verdict = verify_chained_rows(&[record]);
    }
});
