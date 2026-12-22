// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ZEROIZE-GROW (ABI-MIN3-INTERFACE §14 round 6), the crypto arena arm: the arena never reallocates and a
//! worker thread that did crypto frees an all-zero arena on exit. Its own binary: the allocation watch is its
//! global allocator, so the arena's block is read as it is freed. The other arms of the case run in `cases`
//! (tests/c_zeroize_grow.rs). Rule 15: no `unsafe`.
#![forbid(unsafe_code)]

use busbar_plugin_loader::host_fns::HOST;
use busbar_plugin_sdk::host::{alg, crypto_status as status, key_form, CryptoReq, CryptoRet, Ctx};
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::out_bufs::BufQueues;
use busbar_plugin_sdk::types::Bytes;
use busbar_plugin_test::{Block, Watch};

#[global_allocator]
static WATCH: Watch = Watch::new();

/// The arena's fixed size for one outermost entry: 1 MiB + 64 (r4 H3, §10.7).
const ARENA_CAP: usize = (1 << 20) + 64;
/// The most bytes one `random` call answers (§5).
const RANDOM_MAX: usize = 65_536;
const KEY: [u8; 32] = [0x42; 32];

/// One entry through the real guard, over a pooled out buffer of its own.
fn guarded<R>(call: impl FnOnce() -> R) -> R {
    let mut out = BufQueues::global().acquire(4096);
    entry::guard(0x00D1_0001, 1, &mut out, |_lease| call()).expect("the entry ran")
}

/// The raw `crypto` entry of `HOST` with a RAW key.
fn crypto<'e>(ctx: Ctx<'e>, alg: u32, data: &[u8], aux: &[u8]) -> CryptoRet<'e> {
    let crypto = HOST.fns().crypto.expect("HOST carries crypto");
    crypto(
        ctx,
        &CryptoReq {
            alg,
            key_form: key_form::RAW,
            param: 0,
            key: Bytes::new(&KEY),
            data: Bytes::new(data),
            aux: Bytes::new(aux),
            aad: Bytes::EMPTY,
        },
    )
}

/// `plain` sealed in an entry and a scope of its own: nonce(12) || ciphertext || tag(16).
fn sealed(plain: &[u8]) -> Vec<u8> {
    guarded(|| {
        HOST.scoped(|ctx| {
            let sealed = crypto(ctx, alg::AEAD_SEAL, plain, b"");
            assert_eq!(sealed.status, status::OK);
            sealed.out.get().to_vec()
        })
    })
}

/// AEAD_OPEN of a `sealed` answer.
fn open<'e>(ctx: Ctx<'e>, sealed: &[u8]) -> CryptoRet<'e> {
    let (nonce, body) = sealed.split_at(12);
    crypto(ctx, alg::AEAD_OPEN, body, nonce)
}

/// On a worker thread, inside one entry, an `aead_open` of a 900 KiB sealed blob after a 64 KiB one lands right
/// after it in the same block, with the 64 KiB plaintext intact (nothing was moved or freed: the arena was
/// allocated once at its cap and never grows), and an output past the cap is LIMIT with `out` EMPTY. Both outputs
/// stay whole after the outermost exit while the scope that encloses the entry is live; the first entry after that
/// scope starts at that same block's start. When the worker exits, the arena's block is freed all zero: that later
/// entry lent 64 KiB, so the 900 KiB past it were zeroed as the enclosing scope ended.
#[test]
fn the_arena_never_reallocates_and_frees_zero_on_thread_exit() {
    let small_plain = vec![0x5A_u8; 64 << 10];
    let big_plain = vec![0xC3_u8; 900 << 10];
    let freed = WATCH.armed(b"", || {
        std::thread::spawn(move || {
            let small = sealed(&small_plain);
            let big = sealed(&big_plain);
            let base = HOST.scoped(|ctx| {
                let (first, second) = guarded(|| {
                    let first = open(ctx, &small);
                    assert_eq!(first.status, status::OK);
                    let second = open(ctx, &big);
                    assert_eq!(second.status, status::OK);
                    let (a, b) = (first.out.get(), second.out.get());
                    assert_eq!(
                        a.as_ptr().addr() + a.len(),
                        b.as_ptr().addr(),
                        "the 900 KiB output is appended in the same block"
                    );
                    assert_eq!(b, big_plain.as_slice());
                    assert_eq!(a, small_plain.as_slice(), "the 64 KiB output is intact");
                    let random = HOST.fns().random.expect("HOST carries random");
                    let room = ARENA_CAP - a.len() - b.len();
                    assert!(room < RANDOM_MAX);
                    let over = random(ctx, room + 1);
                    assert_eq!((over.status, over.out.is_empty()), (status::LIMIT, true));
                    assert_eq!(a, small_plain.as_slice(), "intact after LIMIT");
                    (first, second)
                });
                let (a, b) = (first.out.get(), second.out.get());
                assert!(
                    a == small_plain.as_slice() && b == big_plain.as_slice(),
                    "both outputs are whole after the exit, while their scope is live"
                );
                a.as_ptr()
            });
            let again = guarded(|| HOST.scoped(|ctx| open(ctx, &small).out.get().as_ptr()));
            assert_eq!(again, base, "the arena is the same block, started over");
            WATCH.block(base, ARENA_CAP);
        })
        .join()
        .expect("the worker");
    });
    assert_eq!(
        freed.block,
        Some(Block {
            nonzero: false,
            canary: false
        }),
        "the worker's arena was freed, all zero, when it exited"
    );
}
