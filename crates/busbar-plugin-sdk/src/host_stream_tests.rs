// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc.2 HOSTDIGEST, the plugin's half of a digest stream (`HostExt::hash_stream`, `HashStream`) over a test
//! `crypto` entry that records each request and lends a canned answer from a busbar-ffi `Arena` (as
//! `host_vt` does); `seen` overwrites the arena before a value is read, so a value that still reads right
//! was copied out before return. The host's half is `host_side::digest_streams`'s tests.

use core::cell::RefCell;

use crate::ffi::host::Arena;

use super::*;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Seen {
    alg: u32,
    key_form: u32,
    param: u64,
    key: Vec<u8>,
    data: Vec<u8>,
    aux: Vec<u8>,
    aad: Vec<u8>,
}

std::thread_local! {
    static ARENA: RefCell<Arena> = RefCell::new(Arena::new(1 << 16));
    static REPLY: RefCell<(u32, Vec<u8>)> = const { RefCell::new((0, Vec::new())) };
    static SEEN: RefCell<Vec<Seen>> = const { RefCell::new(Vec::new()) };
}

extern "C" fn answer<'e>(ctx: Ctx<'e>, req: &CryptoReq<'_>) -> CryptoRet<'e> {
    SEEN.with(|seen| {
        seen.borrow_mut().push(Seen {
            alg: req.alg,
            key_form: req.key_form,
            param: req.param,
            key: req.key.get().to_vec(),
            data: req.data.get().to_vec(),
            aux: req.aux.get().to_vec(),
            aad: req.aad.get().to_vec(),
        });
    });
    let (status, out) = REPLY.with(|reply| reply.borrow().clone());
    if status != crypto_status::OK {
        return CryptoRet::empty(ctx, status);
    }
    match ARENA.with(|arena| arena.borrow_mut().lend(ctx, &out)) {
        Some(out) => CryptoRet { status, _r: 0, out },
        None => CryptoRet::empty(ctx, crypto_status::LIMIT),
    }
}

const NONE: HostFns = HostFns {
    now: None,
    mono: None,
    random: None,
    crypto: None,
    log: None,
    log_level: None,
    grow: None,
    deployment: None,
    service: None,
};
static HOST: Host = Host::new(
    0,
    HostFns {
        crypto: Some(answer),
        ..NONE
    },
);
static NO_CRYPTO: Host = Host::new(0, NONE);

/// The entry's next answer.
fn reply(status: u32, out: &[u8]) {
    REPLY.with(|reply| *reply.borrow_mut() = (status, out.to_vec()));
}

/// The requests made since the last look; the arena is overwritten first (the outermost entry's exit).
fn seen() -> Vec<Seen> {
    ARENA.with(|arena| arena.borrow_mut().drain().fill(0xEE));
    SEEN.with(|seen| core::mem::take(&mut *seen.borrow_mut()))
}

fn one() -> Seen {
    let mut seen = seen();
    assert_eq!(seen.len(), 1, "exactly one host call");
    seen.remove(0)
}

/// HOSTDIGEST, the plugin's half: `hash_stream` asks DIGEST_START with the digest in `param` and reads
/// an 8-byte handle; each step names it in `param` with no key, aux or aad; `finish_into` writes the
/// digest in place and ends the stream (no abort follows); a dropped unfinished stream asks one abort.
#[test]
fn a_hash_stream_marshals_each_step_and_aborts_when_dropped_unfinished() {
    let handle = 0x0102_0304_0506_0708_u64;
    for (h, digest_alg, len) in [
        (Hash::Sha256, alg::SHA256, 32u8),
        (Hash::Sha384, alg::SHA384, 48),
        (Hash::Sha512, alg::SHA512, 64),
        (Hash::Sha1, alg::SHA1, 20),
    ] {
        reply(crypto_status::OK, &handle.to_le_bytes());
        let mut stream = HOST.hash_stream(h).expect("a stream");
        let start = one();
        assert_eq!(
            (start.alg, start.key_form, start.param),
            (alg::DIGEST_START, key_form::RAW, u64::from(digest_alg))
        );
        assert!(start.key.is_empty() && start.data.is_empty() && start.aux.is_empty());
        reply(crypto_status::OK, &[]);
        assert_eq!(stream.update(b"chunk"), Ok(()));
        let update = one();
        assert_eq!(
            (update.alg, update.param, update.data),
            (alg::DIGEST_UPDATE, handle, b"chunk".to_vec())
        );
        assert!(update.key.is_empty() && update.aux.is_empty() && update.aad.is_empty());
        let lent: Vec<u8> = (1..=len).collect();
        reply(crypto_status::OK, &lent);
        let mut out = Digest::empty();
        assert_eq!(stream.finish_into(&mut out), Ok(()));
        let finish = seen();
        assert_eq!(finish.len(), 1, "{h:?}: finish, and no abort after it");
        assert_eq!(
            (finish[0].alg, finish[0].param),
            (alg::DIGEST_FINISH, handle)
        );
        assert_eq!(
            out.as_slice(),
            lent,
            "{h:?}: intact after the arena is overwritten"
        );
    }
    reply(crypto_status::OK, &handle.to_le_bytes());
    let stream = HOST.hash_stream(Hash::Sha256).expect("a stream");
    seen();
    drop(stream);
    let abort = one();
    assert_eq!((abort.alg, abort.param), (alg::DIGEST_ABORT, handle));
    assert!(abort.data.is_empty());
    // MD5 is no stream: refused before any call.
    assert_eq!(HOST.hash_stream(Hash::Md5).err(), Some(CryptoErr::Invalid));
    assert!(seen().is_empty());
    // A handle of any other length, or 0, is a host bug: Err(Rng), and nothing to abort.
    for bad in [&[1_u8; 7][..], &[1; 9][..], &[0; 8][..]] {
        reply(crypto_status::OK, bad);
        assert_eq!(HOST.hash_stream(Hash::Sha256).err(), Some(CryptoErr::Rng));
        assert_eq!(seen().len(), 1, "{bad:?}");
    }
    // A refused start is its error; a refused finish empties the caller's digest.
    reply(crypto_status::LIMIT, &[]);
    assert_eq!(HOST.hash_stream(Hash::Sha256).err(), Some(CryptoErr::Limit));
    seen();
    reply(crypto_status::OK, &handle.to_le_bytes());
    let stream = HOST.hash_stream(Hash::Sha256).expect("a stream");
    let mut out = Digest::empty();
    reply(crypto_status::OK, &[5; 32]);
    assert_eq!(HOST.digest_into(Hash::Sha256, b"m", &mut out), Ok(()));
    reply(crypto_status::INVALID, &[]);
    assert_eq!(stream.finish_into(&mut out), Err(CryptoErr::Invalid));
    assert!(out.as_slice().is_empty());
    assert_eq!(
        seen().len(),
        3,
        "start, digest, finish: no abort after a finish"
    );
    // A host without the crypto entry: no stream.
    assert_eq!(
        NO_CRYPTO.hash_stream(Hash::Sha256).err(),
        Some(CryptoErr::Rng)
    );
}

/// HOSTDIGEST: the digest-stream steps and their bound are generic contract numbers in the block
/// `fp::GENERIC_FP` hashes, carried by the existing `crypto` entry (no new host-table entry).
#[test]
fn the_digest_stream_numbers_are_fixed_and_fingerprinted() {
    assert_eq!(
        [
            alg::DIGEST_START,
            alg::DIGEST_UPDATE,
            alg::DIGEST_FINISH,
            alg::DIGEST_ABORT
        ],
        [128, 129, 130, 131]
    );
    assert_eq!(digest_stream::MAX_OPEN, 65_536);
    // The generic section (GENERIC_FP) states the digest-stream ops.
    for item in [
        "BBC_GENERIC_ALG_DIGEST_START ",
        "BBC_GENERIC_ALG_DIGEST_UPDATE ",
        "BBC_GENERIC_ALG_DIGEST_FINISH ",
        "BBC_GENERIC_ALG_DIGEST_ABORT ",
        "BBC_GENERIC_DIGEST_STREAM_MAX_OPEN ",
    ] {
        assert!(crate::fp::section::GENERIC.contains(item), "{item}");
    }
}
