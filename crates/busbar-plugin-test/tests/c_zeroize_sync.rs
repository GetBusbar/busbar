// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ZEROIZE-SYNC (ABI-MIN3-INTERFACE §14): Sync buffers and the arena read back zero after `Err(Full)`, a refusal
//! and an OK (round 6).
//!
//! W1-H1: the sync-buffer half is the pool's (`sync_bufs`); the arena half runs through the entry guard's
//! outermost-exit reset around real sync entries (`entry::guard`), held off while a loan's scope is live.

use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::host::sync_bufs;
use busbar_plugin_sdk::records::{tag, FailRec, Writer};
use busbar_plugin_sdk::types::Status;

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
/// the raw `HOST` table inside the real `entry::guard`, answer the right bytes. Each output stays whole after the
/// entry's exit while the scope that holds it is live, and once that scope has ended the next entry's output starts
/// where the first one did. The zeroing itself is read from the allocation watch
/// (tests/c_zeroize_grow_arena.rs), never through an ended loan.
#[test]
fn the_arena_starts_over_once_the_scope_around_each_sync_entry_ends() {
    use crate::arena_rig::{self as rig, JEFE_DATA, JEFE_KEY};
    use busbar_plugin_loader::host_fns::HOST;
    use busbar_plugin_sdk::host::{alg, crypto_status as status, CryptoRet, Ctx};

    const SLOT: u32 = 0x00D0_0001;

    /// One sync entry inside an enclosing scope: its output is `want` in the entry and after its exit. Where the
    /// output started.
    fn entry(code: u8, want: &[u8], call: impl for<'e> FnOnce(Ctx<'e>) -> CryptoRet<'e>) -> usize {
        HOST.scoped(|ctx| {
            let ret = rig::guarded(SLOT, code, || {
                let ret = call(ctx);
                assert_eq!(ret.status, status::OK);
                assert_eq!(ret.out.get(), want, "entry {code}, inside");
                ret
            })
            .expect("the entry ran");
            assert_eq!(ret.out.get(), want, "entry {code}, after its exit");
            rig::at(ret)
        })
    }

    let key = [7u8; 32];
    rig::fresh(move || {
        let sealed = rig::guarded(SLOT, 1, || {
            HOST.scoped(|ctx| {
                let sealed = rig::seal(ctx, &key, SECRET);
                assert_eq!(sealed.status, status::OK);
                sealed.out.get().to_vec()
            })
        })
        .expect("the seal entry");

        let opened = entry(2, SECRET, |ctx| rig::open(ctx, &key, &sealed));
        let derived = entry(3, &rig::pbkdf2_one(), |ctx| {
            rig::crypto(ctx, alg::PBKDF2_HMAC_SHA256, b"password", b"salt", b"", 1)
        });
        let mac = entry(4, &rig::jefe_mac(), |ctx| {
            rig::hmac(ctx, JEFE_KEY, JEFE_DATA)
        });
        assert_eq!(
            (derived, mac),
            (opened, opened),
            "each scope's end started the arena over"
        );
    });
}
