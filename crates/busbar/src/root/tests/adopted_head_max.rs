// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADOPTED_HEAD_MAX: the head a CONN_UPGRADED `begin` is handed is at most 64 KiB.

use super::*;
use busbar_plugin_sdk::records::{tag, Reply, Writer};

fn head_of(text_len: usize) -> Reply {
    let mut head = Reply::new();
    head.put_text(tag::H_PATH, &"x".repeat(text_len))
        .expect("a head this size fits a reply");
    head
}

#[test]
fn adopted_head_max_admits_64_kib_and_refuses_one_more_byte() {
    assert_eq!(ADOPTED_HEAD_MAX, 64 * 1024);
    // The largest text record whose head is still within 64 KiB, and the next size up.
    let (mut low, mut high) = (0usize, ADOPTED_HEAD_MAX);
    while low < high {
        let mid = low + (high - low + 1) / 2;
        if head_of(mid).as_bytes().len() <= ADOPTED_HEAD_MAX {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    let largest = low;
    let at = head_of(largest);
    assert!(at.as_bytes().len() <= ADOPTED_HEAD_MAX);
    assert!(
        ADOPTED_HEAD_MAX - at.as_bytes().len() < 16,
        "the head is within a record header of the limit"
    );
    assert_eq!(
        within_adopted_head(&at).expect("a head within 64 KiB is handed on"),
        at.as_bytes().to_vec()
    );
    let over = head_of(largest + 1);
    assert!(over.as_bytes().len() > ADOPTED_HEAD_MAX);
    assert!(matches!(
        within_adopted_head(&over),
        Err(InputError::Capacity)
    ));
}
