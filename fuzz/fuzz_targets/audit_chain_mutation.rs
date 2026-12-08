// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A mutated audit chain never verifies: the input flips bytes of one row of a golden two-row
//! chain (built as kernel-audit's notary_key_v2 tests build theirs). If the mutated rows still
//! decode and the chain still verifies, they must decode to exactly the golden rows: a chain
//! that verifies as a different chain is a forgery the verifier let through.

#![forbid(unsafe_code)]
#![no_main]

use busbar_contract::crypto::{LocalSigner, Signer};
use busbar_kernel_audit::linked_record::{
    chain_record_from_journal_body, verify_chained_rows, AuditChainRecord,
};
use busbar_kernel_audit::notary_key::{notary_key_body, NotaryKeyRecord};
use busbar_kernel_audit::{AuditSigningKey, BootstrapSigner, Fingerprint, LiveSigner};
use libfuzzer_sys::fuzz_target;

/// Rows 1 and 2 of one node's chain, each linked to its predecessor's fingerprint.
fn golden() -> [NotaryKeyRecord; 2] {
    let key = AuditSigningKey::from_seed(&[7; 32]);
    let (_, grant) = key
        .into_grants(LiveSigner::SameAsBootstrap)
        .expect("the fixture key grants");
    let bootstrap = BootstrapSigner::new(grant);
    let live = LocalSigner::from_seed(&[9; 32]).expect("the fixture live key");
    let certificate = bootstrap
        .sign_notary_key(11, 1, Fingerprint::ZERO, live.public_key())
        .expect("the fixture certificate signs");
    let mut first = NotaryKeyRecord {
        node: 11,
        seq: 1,
        chained_ms: 123,
        prev_link: Fingerprint::ZERO,
        fingerprint: Fingerprint::ZERO,
        certificate,
    };
    first.fingerprint = first.recompute_fingerprint();
    let mut second = first.clone();
    second.seq = 2;
    second.prev_link = first.fingerprint;
    second.fingerprint = second.recompute_fingerprint();
    [first, second]
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, edits)) = data.split_first() else {
        return;
    };
    let chain = golden();
    let mut bodies = chain
        .each_ref()
        .map(|row| notary_key_body(row).expect("a golden row encodes"));
    // Each edit is a little-endian position (wrapped into the row) and an XOR mask.
    let body = &mut bodies[usize::from(which & 1)];
    for edit in edits.chunks_exact(3) {
        let at = usize::from(u16::from_le_bytes([edit[0], edit[1]])) % body.len();
        body[at] ^= edit[2];
    }
    let mut rows = Vec::with_capacity(bodies.len());
    for body in &bodies {
        match chain_record_from_journal_body(body, &|_: &str| None) {
            Ok(Some(row)) => rows.push(row),
            _ => return,
        }
    }
    if verify_chained_rows(&rows).is_ok() {
        let golden = chain.map(|row| AuditChainRecord::NotaryKey(Box::new(row)));
        assert_eq!(
            rows.as_slice(),
            golden.as_slice(),
            "a mutated audit chain verified as a different chain"
        );
    }
});
