// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The harness binder's D_REF_PATH custody (Q24): a secret `MemBinder::resolve_refs` writes at a D_REF_PATH is
//! wiped once the resolved bag and the instance are dropped. The scripted value, the value the binder records
//! for `unbind_refs` and the resolved bag are wiping owners, and no plain `Vec` or serde `String` ever holds it
//! (busbar-store-postgres conformance open.0). Linux only (A23).
#![cfg(target_os = "linux")]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use busbar_plugin_test::canary_scan::{WipeProof, PAYLOAD_LEN};
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::{no_refs, MemBinder};
use busbar_ports::binder::ConfigBinder;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[test]
fn a_secret_resolved_at_a_ref_path_is_wiped() {
    let proof = WipeProof::text();
    {
        let mut needs = FakeNeeds::new();
        {
            let staging = proof.text_payload();
            needs.secret("/token", staging.as_bytes());
        }
        let binder = MemBinder::over(Arc::new(needs));
        let config = br#"{"token":{"env":"T"},"keep":"x"}"#;
        let bound = binder
            .bind(1, config, &[], &[], &[], &["/token"])
            .expect("binds");
        let refs = no_refs();
        let mut resolving = binder.resolve_refs(1, 0, bound, &*refs);
        let Poll::Ready(resolved) = resolving
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("the harness binder resolves inline");
        };
        let resolved = resolved.expect("resolves");
        assert!(resolved.len() > PAYLOAD_LEN, "the secret is in the bag");
        drop(resolving);
        drop(resolved);
        binder.unbind(1);
    }
    proof.assert_absent("a secret resolved at a D_REF_PATH");
}
