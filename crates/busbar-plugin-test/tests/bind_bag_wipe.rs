// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The harness binder's settings-bag custody (Q24): a secret the operator wrote as plain text in a settings bag
//! (a password inside a URL, a 1.x literal) is in no block `MemBinder` frees unwiped, through `bind`,
//! `resolve_refs` (with and without a D_REF_PATH reference to resolve), `bind_any` and `unbind_refs`
//! (busbar-hook-webrequest conformance open.8: two canary copies after the instance was dropped). Its own binary:
//! the allocation watch is its global allocator, so every block freed in the armed scope is scanned as it is
//! freed (Linux and macOS). Rule 15: no `unsafe`.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use busbar_contract::secure::SecureVec;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::{no_refs, MemBinder};
use busbar_plugin_test::Watch;
use busbar_ports::binder::ConfigBinder;

#[global_allocator]
static WATCH: Watch = Watch::new();

/// The secret the operator wrote in the bag; only this test's wiping buffers ever hold it on the heap.
const CANARY: &[u8] = b"bind-bag-canary-7f3a9c21e8d4b605";

/// `head`, the canary, `tail`, in a wiping owner.
fn bag(head: &[u8], tail: &[u8]) -> SecureVec {
    let mut out = SecureVec::new();
    for part in [head, CANARY, tail] {
        out.extend(part).expect("the bag fits");
    }
    out
}

/// `resolve_refs` of the harness binder, which resolves inline.
fn resolved(binder: &MemBinder, bound: SecureVec) -> SecureVec {
    let refs = no_refs();
    let mut resolving = binder.resolve_refs(1, 0, bound, &*refs);
    let Poll::Ready(resolved) = resolving
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("the harness binder resolves inline");
    };
    resolved.expect("resolves")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_password_in_a_settings_url_is_wiped_through_bind_and_resolve() {
    let binder = MemBinder::new();
    let config = bag(
        br#"{"url":"https://user:"#,
        br#"@hooks.example/in","keep":"x"}"#,
    );
    let freed = WATCH.armed(CANARY, || {
        let bound = binder.bind(1, &config, &[], &[], &[], &[]).expect("binds");
        let resolved = resolved(&binder, bound);
        assert!(
            contains(&resolved, CANARY),
            "the bag keeps the operator's text"
        );
        drop(resolved);
        binder.unbind(1);
    });
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "a settings-bag secret is in a block the binder freed unwiped: {freed:?}"
    );
}

#[test]
fn a_password_in_a_settings_url_is_wiped_when_a_ref_path_is_resolved_beside_it() {
    let mut needs = FakeNeeds::new();
    needs.secret("/token", b"resolved-token");
    let binder = MemBinder::over(Arc::new(needs));
    let config = bag(
        br#"{"token":{"env":"T"},"url":"https://user:"#,
        br#"@hooks.example/in"}"#,
    );
    let freed = WATCH.armed(CANARY, || {
        let bound = binder
            .bind(1, &config, &[], &[], &[], &["/token"])
            .expect("binds");
        let resolved = resolved(&binder, bound);
        assert!(
            contains(&resolved, CANARY),
            "the bag keeps the operator's text"
        );
        assert!(
            contains(&resolved, b"\"resolved-token\""),
            "the reference is resolved"
        );
        drop(resolved);
        binder.unbind(1);
    });
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "a settings-bag secret is in a block the binder freed unwiped: {freed:?}"
    );
}

#[test]
fn a_literal_secret_left_by_bind_any_is_wiped_through_unbind_refs() {
    let binder = MemBinder::new();
    let config = bag(
        br#"{"password":""#,
        br#"","url":"https://hooks.example/in"}"#,
    );
    let freed = WATCH.armed(CANARY, || {
        let bound = binder
            .bind_any(1, &config, &["/password"], &[], &[], &[])
            .expect("binds");
        let bound = resolved(&binder, bound);
        assert!(
            contains(&bound, CANARY),
            "bind_any leaves a 1.x literal in place"
        );
        let unbound = binder.unbind_refs(1, &bound).expect("unbinds");
        assert!(contains(&unbound, CANARY), "the operator's text comes back");
        drop(unbound);
        drop(bound);
        binder.unbind(1);
    });
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "a settings-bag secret is in a block the binder freed unwiped: {freed:?}"
    );
}
