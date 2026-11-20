// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-SPAN-RECORDS (ABI-MIN3-INTERFACE §14): FB_SPAN_RECORDS (§8.5; A9 + L7 + K8). The export-otlp arm runs in its
//! repo.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use std::sync::Arc;

use busbar_contract::export_calls::ExportCalls;
use busbar_plugin_abi::kinds::export::export as x;

use crate::export_door::{next, open, send, Disk, Double};

/// Core adds the span-record member only for an instance that declared FB_SPAN_RECORDS, and such an instance
/// declares STREAM_TRACES (the describe rule is C-EXPORT-STREAMS); its traces reach the port.
#[test]
fn span_records_core_arms() {
    let (plain, _rx) = Double::new(&[x::STREAM_TRACES], false, None);
    let door = open("c-span-plain", plain, Arc::new(Disk::default()));
    assert!(!door.takes_span_records());

    let (spans, rx) = Double::new(&[x::STREAM_TRACES], true, None);
    let door = open("c-span", spans, Arc::new(Disk::default()));
    assert!(door.takes_span_records());
    send(&door, x::STREAM_TRACES, "{\"span\":1}");
    let call = next(&rx);
    assert_eq!(call.stream, x::STREAM_TRACES);
    assert_eq!(call.lines, vec![b"{\"span\":1}".to_vec()]);
}
