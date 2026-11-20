// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #436 WipeProof rows for the config binder: a D_REF_PATH reference resolves to plaintext that rides in the
//! bag `open` reads and in the bag the plugin settles back, so `resolve_refs` and `unbind_refs` work on the
//! bytes into wiped custody and leave no copy of the value in freed memory. The kernel test binary runs on
//! jemalloc with freed pages kept mapped (lib.rs, `.cargo/config.toml`). Linux only (A23).

use std::sync::Arc;

use busbar_contract::canary_scan::WipeProof;
use busbar_contract::json::{json, Value};
use busbar_contract::plugin_settings::sugar_words::REWRITE_SUGAR;
use busbar_contract::secret_ref::{SecretRef, Sugars};
use busbar_contract::secure::SecureVec;

use super::{Binder, BoxFut, ConfigBinder, RefSource};

/// Resolves every reference to the value it holds (custody: wiped on drop).
struct Holding(SecureVec);
impl RefSource for Holding {
    fn resolve<'a>(
        &'a self,
        _: u64,
        _: u32,
        _: u32,
        _: &'a SecretRef,
    ) -> BoxFut<'a, Option<SecureVec>> {
        Box::pin(async move { Some(self.0.clone()) })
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

fn run<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(f)
}

/// A bag whose D_REF_PATH value is followed by a long member, so a growing encoder buffer is moved after the
/// value is written into it.
fn config() -> Vec<u8> {
    let pad = "p".repeat(600);
    let mut text = String::from(r#"{"db_path":{"env":"DB"},"busy_timeout_ms":5000,"pad":""#);
    text.push_str(&pad);
    text.push_str(r#""}"#);
    text.into_bytes()
}

fn reference_restored(back: &[u8]) {
    let read: Value = busbar_contract::json::parse_value(back).expect("json");
    assert_eq!(
        busbar_contract::json::pointer(&read, "/db_path"),
        Some(&json!({"env": "DB"}))
    );
    assert_eq!(
        busbar_contract::json::pointer(&read, "/busy_timeout_ms"),
        Some(&json!(5000))
    );
}

#[test]
fn a_resolved_reference_value_is_left_nowhere_but_the_returned_custody() {
    let b = binder();
    let bound = b
        .bind(3, &config(), &[], &[], &[], &["/db_path"])
        .expect("binds");
    let proof = WipeProof::text();
    {
        let secret = proof.text_payload();
        let source = Holding(SecureVec::from(secret.as_str().as_bytes()));
        let resolved = run(b.resolve_refs(3, 0, bound, &source)).expect("resolves");
        assert!(resolved.len() > 600 + secret.as_str().len());
    }
    proof.assert_absent("resolve_refs: the resolved value");
}

#[test]
fn unbinding_a_settled_bag_leaves_no_copy_of_the_resolved_value() {
    let b = binder();
    let bound = b
        .bind(4, &config(), &[], &[], &[], &["/db_path"])
        .expect("binds");
    let proof = WipeProof::text();
    {
        let secret = proof.text_payload();
        let source = Holding(SecureVec::from(secret.as_str().as_bytes()));
        let resolved = run(b.resolve_refs(4, 0, bound, &source)).expect("resolves");
        let back = b.unbind_refs(4, &resolved).expect("unbinds");
        reference_restored(&back);
    }
    proof.assert_absent("unbind_refs: the settled bag's resolved value");
}
