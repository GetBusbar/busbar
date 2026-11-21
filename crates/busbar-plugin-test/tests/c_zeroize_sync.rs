// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ZEROIZE-SYNC (ABI-MIN3-INTERFACE §14): Sync buffers and the arena read back zero after `Err(Full)`, a refusal
//! and an OK (round 6).
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).
//!
//! W1-H1: the sync-buffer half is the pool's (`sync_bufs`); the arena half runs through the entry guard's
//! outermost-exit reset around real sync entries (`entry::guard`).

use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::host::sync_bufs;
use busbar_plugin_abi::records::{tag, FailRec, Writer};
use busbar_plugin_abi::types::Status;

const SECRET: &[u8] = b"hmac-key-0123456789abcdef";

fn zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

#[test]
fn sync_buffers_read_back_zero_after_full_a_refusal_and_an_ok() {
    // Err(Full): the call fills out to max_out and the next record does not fit.
    sync_bufs(4096, |args, out| {
        args.put(tag::TEXT, SECRET).expect("args");
        out.put(tag::TEXT, &[0x5A; 4060]).expect("first");
        assert!(out.put(tag::TEXT, SECRET).is_err(), "over max_out");
    });
    // A refusal: the answer is one FAIL whose text names the secret.
    sync_bufs(4096, |args, out| {
        assert!(zero(args.whole()) && zero(out.whole()), "after Err(Full)");
        let head = FailRec {
            status: Status::REFUSED.0,
            code: refused::R_DENIED,
        };
        out.put_pod_tail(tag::FAIL, &head, SECRET).expect("fail");
    });
    // An OK.
    sync_bufs(4096, |args, out| {
        assert!(zero(args.whole()) && zero(out.whole()), "after a refusal");
        out.put(tag::TEXT, SECRET).expect("ok");
    });
    sync_bufs(4096, |args, out| {
        assert!(zero(args.whole()) && zero(out.whole()), "after an OK");
    });
}

/// The arena half (round 6, I11): an `aead_open`, a `pbkdf2_sha256` and an `hmac`, each made by a sync entry through
/// the raw `HOST` table inside the real `entry::guard`, answer the right bytes inside the entry, and each output
/// reads back all zero once that entry has returned (the outermost exit's reset).
#[test]
fn the_arena_reads_back_zero_after_each_sync_entry() {
    use crate::arena_rig::{self as rig, JEFE_DATA, JEFE_KEY};
    use busbar_plugin_abi::host::{alg, crypto_status as status};
    use busbar_plugin_abi::host_side::host_vt::HOST;

    const SLOT: u32 = 0x00D0_0001;
    let key = [7u8; 32];
    rig::fresh(move || {
        HOST.scoped(|ctx| {
            let sealed = rig::guarded(SLOT, 1, || {
                let sealed = rig::seal(ctx, &key, SECRET);
                assert_eq!(sealed.status, status::OK);
                sealed.out.get().to_vec()
            })
            .expect("the seal entry");

            let opened = rig::guarded(SLOT, 2, || {
                let opened = rig::open(ctx, &key, &sealed);
                assert_eq!(opened.status, status::OK);
                assert_eq!(opened.out.get(), SECRET, "aead_open inside the entry");
                opened
            })
            .expect("the aead_open entry");
            assert!(
                zero(opened.out.get()),
                "the aead_open output after its entry"
            );

            let derived = rig::guarded(SLOT, 3, || {
                let derived =
                    rig::crypto(ctx, alg::PBKDF2_HMAC_SHA256, b"password", b"salt", b"", 1);
                assert_eq!(derived.status, status::OK);
                assert_eq!(
                    derived.out.get(),
                    rig::pbkdf2_one().as_slice(),
                    "pbkdf2 inside the entry"
                );
                derived
            })
            .expect("the pbkdf2 entry");
            assert!(
                zero(derived.out.get()),
                "the pbkdf2_sha256 output after its entry"
            );

            let mac = rig::guarded(SLOT, 4, || {
                let mac = rig::hmac(ctx, JEFE_KEY, JEFE_DATA);
                assert_eq!(mac.status, status::OK);
                assert_eq!(
                    mac.out.get(),
                    rig::jefe_mac().as_slice(),
                    "hmac inside the entry"
                );
                mac
            })
            .expect("the hmac entry");
            assert!(zero(mac.out.get()), "the hmac output after its entry");
        });
    });
}
