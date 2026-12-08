// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The journal record decoder on untrusted stored bytes: it never panics, and a record it reads
//! encodes back to bytes that decode to the same record.

#![forbid(unsafe_code)]
#![no_main]

use busbar_kernel_wal::journal::JournalRecord;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = JournalRecord::decode(data) {
        let again = JournalRecord::decode(&record.encode()).ok();
        assert_eq!(
            again.as_ref(),
            Some(&record),
            "journal record does not round-trip"
        );
    }
});
