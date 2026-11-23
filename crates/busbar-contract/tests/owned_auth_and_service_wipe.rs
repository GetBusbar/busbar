// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Owned auth inputs, shared secrets and service results are wiped on every exit (Q24, UNSAFE-MIN
//! §4.4). Each owned buffer in turn carries a fresh canary; it leaves by success, failure,
//! cancellation, unwinding, its last shared owner, a clone's drop, a late send or a transfer; then a
//! scan of this process's memory must not find the canary. Wherever an owner is still alive part-way,
//! the canary must still be found. Linux only (A23).
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use busbar_contract::auth_calls::FieldsRequest;
use busbar_contract::secure::SecureVec;
use busbar_contract::services::Stored;
use busbar_contract::Secret;

use busbar_contract::canary_scan::WipeProof;

/// The shipped allocator, so the scan reads what production would leave behind.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A request whose one owned input, the caller credential, holds `secret` (its only copy), moved
/// into a shared `Secret`. Every other input is lent from the outbound request the framer sends,
/// which owns those bytes; the request copies none of them.
fn fields_request(secret: &str) -> FieldsRequest<'static> {
    FieldsRequest {
        point: busbar_contract::route::AuthPoint::HeadBody,
        conn: 1,
        unit: 2,
        body: Some(&b"private-body"[..]),
        method: b"private-method",
        authority: "private-authority",
        path: b"/private-path",
        query: Some(&b"credential=private-query"[..]),
        timestamp: 0,
        headers: &[],
        defaults: &[],
        caller_credential: Some(Secret::new(secret.as_bytes().to_vec()).share()),
        extensions: b"private-extensions",
    }
}

fn returned<T>(_owned: T, fail: bool) -> Result<(), ()> {
    if fail {
        Err(())
    } else {
        Ok(())
    }
}

fn cancel<T>(owned: T, proof: &mut WipeProof) {
    let mut pending = Box::pin(async move {
        let owned = owned;
        std::future::pending::<()>().await;
        drop(owned);
    });
    assert_eq!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    );
    proof.assert_held("pending still owns its bytes");
    drop(pending);
}

#[test]
fn the_scan_distinguishes_plain_and_zeroized_buffers() {
    let proof = WipeProof::new();
    let plain = proof.payload().to_vec();
    drop(plain);
    assert!(
        proof.canary_copies("a plain buffer") >= 1,
        "a plain buffer's freed bytes must be found"
    );
    let proof = WipeProof::new();
    let wiped = SecureVec::from(proof.payload().to_vec());
    drop(wiped);
    proof.assert_absent("a SecureVec");
}

#[test]
fn outbound_auth_inputs_wipe_on_success_failure_cancel_unwind_and_last_owner_drop() {
    for exit in [
        "return", "failure", "cancel", "unwind", "shared", "transfer",
    ] {
        let what = format!("caller-credential on {exit}");
        let mut proof = WipeProof::text();
        let staging = proof.text_payload();
        let mut request = fields_request(&staging);
        drop(staging);
        match exit {
            "cancel" => cancel(request, &mut proof),
            "unwind" => {
                assert!(std::panic::catch_unwind(move || {
                    let _request = request;
                    panic!("auth-input-owner-unwind fixture");
                })
                .is_err());
            }
            "shared" => {
                let first = Arc::new(request);
                let last = Arc::clone(&first);
                drop(first);
                proof.assert_held("the last shared owner still holds the inputs");
                drop(last);
            }
            "transfer" => {
                let next = FieldsRequest {
                    caller_credential: std::mem::take(&mut request.caller_credential),
                    ..FieldsRequest::default()
                };
                drop(request);
                proof.assert_held("the next owner still holds the inputs");
                drop(next);
            }
            _ => assert_eq!(
                returned(request, exit == "failure").is_err(),
                exit == "failure"
            ),
        }
        proof.assert_absent(&what);
    }
}

busbar_contract::own_seal!(Own);

/// SINGLE-PATH SP-AU6: a `SharedSecret`'s handles share one buffer; it stays intact while any
/// handle lives and is wiped, by `Secret`'s own `Drop`, when the last one drops.
#[test]
fn shared_secret_wiped_on_last_drop() {
    let mut proof = WipeProof::new();
    let staging = proof.payload();
    let first = Secret::<Vec<u8>, Own>::held(staging.to_vec()).share();
    let others: Vec<_> = (0..3).map(|_| first.clone()).collect();
    let last = first.clone();
    drop(first);
    drop(others);
    assert_eq!(
        last.expose_own(&Own::here()).as_slice(),
        staging.as_slice(),
        "the bytes stay intact while any handle lives"
    );
    drop(staging);
    proof.assert_held("a handle remains, so the one buffer is still held");
    drop(last);
    proof.assert_absent("the last handle's drop wipes the one buffer before it is freed");
}

#[test]
fn service_result_bytes_wipe_after_clone_cancel_forget_failure_unwind_and_transfer() {
    for exit in [
        "return", "failure", "cancel", "unwind", "shared", "clone", "transfer", "late",
    ] {
        let mut proof = WipeProof::new();
        let mut stored = Stored::ready(1);
        stored.bytes = proof.payload().to_vec();
        if exit == "clone" {
            let clone = stored.clone();
            drop(stored);
            stored = clone;
        }
        match exit {
            "cancel" => cancel(stored, &mut proof),
            "unwind" => {
                assert!(std::panic::catch_unwind(move || {
                    let _stored = stored;
                    panic!("service-result-owner-unwind fixture");
                })
                .is_err());
            }
            "shared" => {
                let first = Arc::new(stored);
                let last = Arc::clone(&first);
                drop(first);
                proof.assert_held("the last shared owner still holds the result");
                drop(last);
            }
            "transfer" => {
                let mut next = Stored::ready(stored.value);
                next.bytes = std::mem::take(&mut stored.bytes);
                drop(stored);
                proof.assert_held("the next owner still holds the result");
                drop(next);
            }
            "late" => {
                let (tx, rx) = std::sync::mpsc::channel();
                drop(rx);
                drop(tx.send(stored));
            }
            _ => assert_eq!(
                returned(stored, exit == "failure").is_err(),
                exit == "failure"
            ),
        }
        proof.assert_absent(exit);
    }
}

#[test]
fn a_stored_result_never_debug_prints_its_payload() {
    let mut stored = Stored::ready(1);
    stored.bytes = b"private-service-credential".to_vec();
    let shown = format!("{stored:?}");
    assert!(!shown.contains("private-service-credential"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}
