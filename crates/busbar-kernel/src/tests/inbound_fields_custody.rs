// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! HEADER-COPY designer conditions for [`Fields`], the one wiping buffer of a head's field lines:
//! (1) its room is fixed at construction and a push past it refuses, appending nothing;
//! (2) its wipe runs on every exit: a decode refused part-way (a half-filled buffer holding an
//! `Authorization` value: residue witness), a dropped future, an unwind. The kernel test binary
//! runs on jemalloc with freed pages kept mapped (lib.rs); the residue scan is Linux only (A23).

use std::future::Future;
use std::task::{Context, Poll, Waker};

use busbar_contract::canary_scan::WipeProof;
use busbar_contract::secure::wipe_counts;

use super::Fields;

const AUTHORIZATION: &str = "authorization";

#[test]
fn the_room_is_fixed_at_construction_and_a_push_past_it_refuses_appending_nothing() {
    let mut fields = Fields::with_room(2, AUTHORIZATION.len() + 6 + 4 + 3).expect("room");
    fields
        .push(AUTHORIZATION, b"Bearer")
        .expect("first line fits");
    // One byte over the room left: refused (the decode maps this to `InputError::Capacity`, as the
    // per-line copy's exact reservation did), nothing appended, nothing reallocated.
    assert_eq!(fields.push("host", b"abcd"), None);
    assert_eq!(fields.len(), 1);
    // The room (16 bytes of lengths + 26) is unchanged: one line charged at its descriptor.
    assert_eq!(
        fields.charge(),
        Some(42 - 8 + 48),
        "the room did not change"
    );
    // A third line past the line count refuses as well, even when empty.
    fields
        .push("x-a", b"")
        .expect("the second line fits exactly");
    assert_eq!(
        fields.push("", b""),
        None,
        "no room for a third line's lengths"
    );
    assert_eq!(
        fields.iter().collect::<Vec<_>>(),
        vec![(AUTHORIZATION, &b"Bearer"[..]), ("x-a", &b""[..])]
    );
}

/// A decode that quoted room for every line, copied the `Authorization` line and was then refused
/// (the `?` drops the half-filled buffer, as `decode_head` does).
fn refused_mid_decode(value: &[u8]) -> Result<Fields, ()> {
    let mut fields =
        Fields::with_room(2, AUTHORIZATION.len() + value.len() + "x-next".len() + 4).ok_or(())?;
    fields.push(AUTHORIZATION, value).ok_or(())?;
    fields.push("x-next", b"longer than its quote").ok_or(())?;
    Ok(fields)
}

#[test]
fn a_decode_refused_part_way_leaves_no_copy_of_the_authorization_value() {
    let proof = WipeProof::new();
    {
        let value = proof.payload();
        let drops = wipe_counts().1;
        assert!(
            refused_mid_decode(&value).is_err(),
            "the second line is refused"
        );
        assert_eq!(
            wipe_counts().1,
            drops + 1,
            "the half-filled buffer was wiped"
        );
    }
    proof.assert_absent("Fields: a half-filled buffer refused mid-decode");
}

#[test]
fn a_dropped_future_holding_the_fields_wipes_them() {
    let proof = WipeProof::new();
    {
        let value = proof.payload();
        let mut fields =
            Fields::with_room(1, AUTHORIZATION.len() + value.len()).expect("room for one line");
        fields.push(AUTHORIZATION, &value).expect("the line fits");
        let mut pending = Box::pin(async move {
            std::future::pending::<()>().await;
            drop(fields);
        });
        assert_eq!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        );
        let drops = wipe_counts().1;
        drop(pending);
        assert_eq!(wipe_counts().1, drops + 1, "cancellation wiped the buffer");
    }
    proof.assert_absent("Fields: owned by a cancelled future");
}

#[test]
fn an_unwind_through_the_owner_wipes_the_fields() {
    let mut fields = Fields::with_room(1, AUTHORIZATION.len() + 8).expect("room for one line");
    fields
        .push(AUTHORIZATION, b"Bearer x")
        .expect("the line fits");
    let drops = wipe_counts().1;
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _owner = fields;
        panic!("unwind through the owner of a head's fields");
    }));
    assert!(unwound.is_err());
    assert_eq!(wipe_counts().1, drops + 1, "the unwind wiped the buffer");
}
