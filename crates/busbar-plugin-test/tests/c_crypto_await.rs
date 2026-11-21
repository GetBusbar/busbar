// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-CRYPTO-AWAIT (ABI-MIN3-INTERFACE §14): SCRAM shape: `random` and `crypto` inside a poll.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use std::sync::Arc;

use busbar_plugin_test::suites::harness::no_refs;

use crate::arena_rig as rig;
use crate::min3_second::{self as fx, ParkNeeds, PROBE};

/// What the probe recorded as `what` under `tag`, in order.
pub(crate) fn recorded(tag: &str, what: &str) -> Vec<Vec<u8>> {
    fx::inputs(tag)
        .into_iter()
        .filter(|(w, _)| *w == what)
        .map(|(_, bytes)| bytes)
        .collect()
}

/// A secret image's `open` driven by the registry through the real driver and `entry::guard` (§10.7: crypto works
/// in every entry, async polls included, independent of ACTIVE): in its first poll it takes a 24-byte nonce, then
/// it awaits a Need, and in the resumed poll (a later driver step) it takes another nonce, derives PBKDF2-HMAC-SHA256
/// and an HMAC and seals then opens an AEAD blob. Every call answers, with the known answers, and the two nonces
/// differ.
#[test]
fn random_and_crypto_inside_a_poll() {
    const TAG: &str = "crypto-await";
    let needs = Arc::new(ParkNeeds::default());
    let registry = fx::registry(
        Arc::clone(&needs),
        busbar_plugin_loader::instance::Ceilings::DEFAULT.max_steps,
        &[fx::probe::PLUGIN.plugin()],
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime");
    let spec = fx::spec(PROBE, TAG, br#"{"tag":"crypto-await","crypto":true}"#);
    let port = rt
        .block_on(registry.open_secret(&spec, &needs, &no_refs()))
        .unwrap_or_else(|e| panic!("the open: {e:?}"));

    let failed: Vec<String> = recorded(TAG, "crypto.failed")
        .iter()
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect();
    assert!(failed.is_empty(), "every call answered: {failed:?}");
    let (first, resumed) = (
        recorded(TAG, "crypto.nonce.open"),
        recorded(TAG, "crypto.nonce.resume"),
    );
    assert!(!first.is_empty() && !resumed.is_empty(), "both polls ran");
    for nonce in first.iter().chain(&resumed) {
        assert_eq!(nonce.len(), 24);
        assert!(!rig::zero(nonce), "a nonce is never all zero");
    }
    assert!(
        first.iter().all(|nonce| !resumed.contains(nonce)),
        "each poll's nonce is fresh"
    );
    assert_eq!(recorded(TAG, "crypto.pbkdf2"), [rig::pbkdf2_one()]);
    assert_eq!(recorded(TAG, "crypto.hmac"), [rig::jefe_mac()]);
    assert_eq!(recorded(TAG, "crypto.aead_open"), [b"plain text".to_vec()]);
    drop(port);
}
