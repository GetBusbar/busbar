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

/// `resolve_refs`, which answers on its first poll for a source that answers at once. It takes the future, not
/// the bound bag, so the bag goes from `bind` to `resolve_refs` in whatever owner `bind` returns.
fn ready<T>(mut resolving: BoxFut<'_, T>) -> T {
    let Poll::Ready(resolved) = resolving
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("resolve_refs answers at once for a ready source");
    };
    resolved
}

/// `bind`'s bag through `resolve_refs`.
fn resolved(binder: &Binder, instance: u64, bound: SecureVec) -> SecureVec {
    ready(binder.resolve_refs(instance, 0, bound, &Fixed)).expect("resolves")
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

/// K-1's canary: the operator wrote it with a JSON escape ([`ESCAPED_CANARY_TEXT`], its first `-` as `\u002d`), so
/// the input never holds it whole; only a decoder's output does.
const ESCAPED_CANARY: &[u8] = b"core-bind-escaped-canary-5d1e9b07a3c4f286";
/// [`ESCAPED_CANARY`] as the operator wrote it in the bag.
const ESCAPED_CANARY_TEXT: &[u8] = br"core\u002dbind-escaped-canary-5d1e9b07a3c4f286";

/// One whole binding of `config` on a binder of its own, which the call drops: `bind` (beside a D_REF_PATH
/// reference), `resolve_refs`, `unbind_refs` of the resolved bag, `unbind`.
fn bind_resolve_unbind(config: &[u8]) {
    let binder = binder();
    let bound = binder
        .bind(3, config, &[], &[], &[], &["/db_path"])
        .expect("binds");
    let resolved = resolved(&binder, 3, bound);
    assert!(
        contains(&resolved, ESCAPED_CANARY),
        "the bag keeps the operator's decoded text"
    );
    assert!(
        contains(&resolved, b"\"/tmp/x.db\""),
        "the reference is resolved"
    );
    let back = binder.unbind_refs(3, &resolved).expect("unbinds");
    assert!(
        contains(&back, ESCAPED_CANARY),
        "the operator's text comes back"
    );
    drop(back);
    drop(resolved);
    binder.unbind(3);
}

/// K-1: a password the operator wrote inside a URL with a JSON escape is decoded by whatever reads the bag. No
/// block freed on the way (a reader's escape scratch included) may still hold the decoded text, and every block
/// the scope allocated is freed in it, so every one was scanned.
#[test]
fn an_escaped_password_in_a_settings_url_leaves_no_decoded_copy_in_a_freed_block() {
    let mut config = SecureVec::new();
    for part in [
        &br#"{"db_path":{"env":"DB"},"url":"https://u:pass"#[..],
        ESCAPED_CANARY_TEXT,
        br#"@h.example/"}"#,
    ] {
        config.extend(part).expect("the bag fits");
    }
    assert!(
        !contains(&config, ESCAPED_CANARY),
        "the input never holds the canary whole"
    );
    // Once outside the watch: what the path sets up once per process or thread is not this scope's.
    bind_resolve_unbind(&config);
    let freed = WATCH.armed_here(ESCAPED_CANARY, || bind_resolve_unbind(&config));
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "the decoded password is in a block core's binder freed unwiped: {freed:?}"
    );
    assert_eq!(
        freed.alloc_bytes, freed.bytes,
        "a block the scope allocated was not freed in it (so not scanned): {freed:?}"
    );
}
