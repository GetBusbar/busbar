// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-APPEND (ABI-MIN3-INTERFACE §14): File-sink appends (§12.21).
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use std::sync::Arc;
use std::time::Duration;

use busbar_plugin_abi::kinds::export::export as x;
use busbar_plugin_loader::export_pump::AppendDenied;
use busbar_ports::export::Delivered;

use crate::export_door::{await_custody, next, open, send, Disk, Double};

/// An APPEND answer with no bytes lands the delivered lines verbatim at the bound destination; one with bytes
/// lands the plugin's own bytes; both count ACCEPTED (the disk lane does not sync, never DURABLE); a destination
/// the instance does not bind drops the lines and counts them, with no resend.
#[test]
fn file_sink_appends() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS], false, None);
    port.answer(Ok(Delivered::Append {
        dest: 1,
        bytes: None,
        accepted: 1,
    }));
    port.answer(Ok(Delivered::Append {
        dest: 2,
        bytes: Some(b"rendered\n".to_vec()),
        accepted: 1,
    }));
    port.answer(Ok(Delivered::Append {
        dest: 9,
        bytes: None,
        accepted: 1,
    }));
    let disk = Arc::new(Disk::default());
    let door = open("c-append", port, disk.clone());

    send(&door, x::STREAM_LOGS, "{\"a\":1}");
    let _ = next(&rx);
    await_custody(&door, x::STREAM_LOGS, x::CUSTODY_ACCEPTED, 1);
    send(&door, x::STREAM_LOGS, "{\"b\":2}");
    let _ = next(&rx);
    await_custody(&door, x::STREAM_LOGS, x::CUSTODY_ACCEPTED, 2);
    assert_eq!(
        *disk.appended.lock().unwrap(),
        vec![(1, b"{\"a\":1}\n".to_vec()), (2, b"rendered\n".to_vec())]
    );
    assert_eq!(door.custody_total(x::STREAM_LOGS, x::CUSTODY_DURABLE), 0);

    *disk.deny.lock().unwrap() = Some(AppendDenied::Foreign);
    send(&door, x::STREAM_LOGS, "{\"c\":3}");
    let _ = next(&rx);
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    assert_eq!(door.dropped(), 1);
}
