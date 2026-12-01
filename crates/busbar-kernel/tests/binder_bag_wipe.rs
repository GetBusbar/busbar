// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's config binder keeps a settings-bag secret out of every block it frees unwiped (Q24): a password the
//! operator wrote inside a URL rides through `bind` (the tree it walks, the bag it encodes) and `resolve_refs`
//! (with and without a D_REF_PATH reference beside it), and no freed block may still hold it (the harness
//! binder's twin: busbar-hook-webrequest conformance open.8). Its own binary: the allocation watch is its global
//! allocator, so every block freed in the armed scope is scanned as it is freed (Linux and macOS). No `unsafe`.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use busbar_contract::plugin_settings::sugar_words::REWRITE_SUGAR;
use busbar_contract::secret_ref::{SecretRef, Sugars};
use busbar_contract::secure::SecureVec;
use busbar_kernel::plugin_config::Binder;
use busbar_plugin_sdk::ffi::test_watch::Watch;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_ports::binder::{ConfigBinder, RefSource};

#[global_allocator]
static WATCH: Watch = Watch::new();

/// The secret the operator wrote in the bag; only this test's wiping buffers ever hold it on the heap.
const CANARY: &[u8] = b"core-bind-canary-3e8b51d07c9f2a64";

/// Resolves every reference to a fixed value.
struct Fixed;
impl RefSource for Fixed {
    fn resolve<'a>(
        &'a self,
        _: u64,
        _: u32,
        _: u32,
        _: &'a SecretRef,
    ) -> BoxFut<'a, Option<SecureVec>> {
        Box::pin(async { Some(SecureVec::from(&b"/tmp/x.db"[..])) })
    }
}

fn binder() -> Binder {
    let mut s = Sugars::default();
    s.declare(
        "busbar-secret-env",
        &[(REWRITE_SUGAR, "env".into(), "name".into())],
    )
    .expect("one shorthand");
    Binder::new(Arc::new(s), Vec::new())
}

/// `head`, the canary, `tail`, in a wiping owner.
fn bag(head: &[u8], tail: &[u8]) -> SecureVec {
    let mut out = SecureVec::new();
    for part in [head, CANARY, tail] {
        out.extend(part).expect("the bag fits");
    }
    out
}

/// `resolve_refs`, which answers on its first poll for a source that answers at once.
fn resolved(binder: &Binder, instance: u64, bound: Vec<u8>) -> SecureVec {
    let mut resolving = binder.resolve_refs(instance, 0, bound, &Fixed);
    let Poll::Ready(resolved) = resolving
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("resolve_refs answers at once for a ready source");
    };
    resolved.expect("resolves")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_password_in_a_settings_url_is_wiped_through_bind_and_resolve() {
    let binder = binder();
    let config = bag(
        br#"{"url":"https://user:"#,
        br#"@hooks.example/in","keep":"x"}"#,
    );
    let freed = WATCH.armed(CANARY, || {
        let bound = binder.bind(1, &config, &[], &[], &[], &[]).expect("binds");
        let resolved = resolved(&binder, 1, bound);
        assert!(
            contains(&resolved, CANARY),
            "the bag keeps the operator's text"
        );
        drop(resolved);
        binder.unbind(1);
    });
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "a settings-bag secret is in a block core's binder freed unwiped: {freed:?}"
    );
}

#[test]
fn a_password_in_a_settings_url_is_wiped_when_a_ref_path_is_resolved_beside_it() {
    let binder = binder();
    let config = bag(
        br#"{"db_path":{"env":"DB"},"url":"https://user:"#,
        br#"@hooks.example/in"}"#,
    );
    let freed = WATCH.armed(CANARY, || {
        let bound = binder
            .bind(2, &config, &[], &[], &[], &["/db_path"])
            .expect("binds");
        let resolved = resolved(&binder, 2, bound);
        assert!(
            contains(&resolved, CANARY),
            "the bag keeps the operator's text"
        );
        assert!(
            contains(&resolved, b"\"/tmp/x.db\""),
            "the reference is resolved"
        );
        drop(resolved);
        binder.unbind(2);
    });
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "a settings-bag secret is in a block core's binder freed unwiped: {freed:?}"
    );
}
